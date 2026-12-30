using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests;

/// <summary>How a <see cref="ChildProcess"/> ended.</summary>
/// <param name="ExitCode">The child's exit code; meaningless when <paramref name="TimedOut"/>.</param>
/// <param name="TimedOut">The child outlived its timeout and was killed.</param>
/// <param name="Output">The child's standard output and error, interleaved.</param>
internal readonly record struct ChildProcessResult(int ExitCode, bool TimedOut, string Output);

/// <summary>
/// Runs a child process that inherits nothing from this one but its own standard input, output and error.
/// </summary>
/// <remarks>
/// <para>
/// On Windows, <see cref="Process.Start(ProcessStartInfo)"/> with redirected streams calls <c>CreateProcess</c> with
/// <c>bInheritHandles</c> set, so the child gets a copy of every inheritable handle this process holds at that moment,
/// and keeps it until it exits. A module that opens its files through the C runtime's <c>_open</c> without
/// <c>_O_NOINHERIT</c> (SoftHSMv2 does, for each token object's file) makes those handles inheritable. While a child
/// holds one, Windows refuses to delete the file (a sharing violation), and the module's <c>C_DestroyObject</c> of
/// that object fails with <c>CKR_FUNCTION_FAILED</c> in a test that has nothing to do with the child.
/// </para>
/// <para>
/// So on Windows this starts the child through <c>CreateProcessW</c> with a
/// <c>PROC_THREAD_ATTRIBUTE_HANDLE_LIST</c> naming only the child's two pipe ends: whatever a module in this process
/// has open stays here. On Linux and macOS, where a file can be unlinked while another process has it open, it uses
/// <see cref="Process"/>.
/// </para>
/// </remarks>
internal static class ChildProcess
{
    /// <summary>Runs <paramref name="fileName"/> to its end, or until <paramref name="timeout"/>, then kills it.</summary>
    /// <param name="fileName">The executable's full path.</param>
    /// <param name="arguments">The arguments, each passed to the child as one argument.</param>
    /// <param name="environment">Variables the child gets on top of this process's environment.</param>
    /// <param name="standardInput">Bytes written to the child's standard input, which is then closed: lines, each ending in
    /// a newline, or nothing. Sent as bytes, so a secret in them never becomes a string here.</param>
    /// <param name="timeout">How long the child may run.</param>
    /// <param name="started">Called once the child is running, before this waits for it.</param>
    internal static ChildProcessResult Run(string fileName, IReadOnlyList<string> arguments, IReadOnlyDictionary<string, string> environment,
        ReadOnlyMemory<byte> standardInput, TimeSpan timeout, Action? started = null)
        => OperatingSystem.IsWindows()
            ? WindowsChildProcess.Run(fileName, arguments, environment, standardInput, timeout, started)
            : RunWithProcess(fileName, arguments, environment, standardInput, timeout, started);

    private static ChildProcessResult RunWithProcess(string fileName, IReadOnlyList<string> arguments,
        IReadOnlyDictionary<string, string> environment, ReadOnlyMemory<byte> standardInput, TimeSpan timeout, Action? started)
    {
        var start = new ProcessStartInfo(fileName)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (string argument in arguments)
            start.ArgumentList.Add(argument);
        foreach ((string name, string value) in environment)
            start.Environment[name] = value;

        using Process child = Process.Start(start) ?? throw new InvalidOperationException($"{fileName} did not start.");
        var output = new StringBuilder();
        child.OutputDataReceived += (_, e) => { if (e.Data is not null) lock (output) output.AppendLine(e.Data); };
        child.ErrorDataReceived += (_, e) => { if (e.Data is not null) lock (output) output.AppendLine(e.Data); };
        bool inputTaken = Write(child.StandardInput.BaseStream, standardInput);
        try
        {
            child.StandardInput.Close();
        }
        catch (IOException)
        {
            inputTaken = false;
        }
        if (!inputTaken)
            output.AppendLine(InputRefused);
        child.BeginOutputReadLine();
        child.BeginErrorReadLine();
        started?.Invoke();
        if (!child.WaitForExit(timeout))
        {
            child.Kill(entireProcessTree: true);
            child.WaitForExit();
            lock (output)
                return new ChildProcessResult(-1, TimedOut: true, output.ToString());
        }
        child.WaitForExit(); // drains the redirected streams
        lock (output)
            return new ChildProcessResult(child.ExitCode, TimedOut: false, output.ToString());
    }

    /// <summary>What the output says when the child closed its standard input before taking all of it.</summary>
    internal const string InputRefused = "[the child closed its standard input before reading all of it]";

    // Writes the bytes. A child that has already exited, or closed its input, leaves a broken pipe: that is its answer,
    // reported in its output for whoever reads why it failed, not a failure of this process.
    internal static bool Write(Stream input, ReadOnlyMemory<byte> bytes)
    {
        try
        {
            input.Write(bytes.Span);
            input.Flush();
            return true;
        }
        catch (IOException)
        {
            return false;
        }
    }

    /// <summary>
    /// Builds a Windows command line that the C runtime's and <c>CommandLineToArgvW</c>'s parsing split back into
    /// exactly <paramref name="fileName"/> and <paramref name="arguments"/>.
    /// </summary>
    internal static string CommandLine(string fileName, IReadOnlyList<string> arguments)
    {
        var line = new StringBuilder();
        AppendArgument(line, fileName);
        foreach (string argument in arguments)
        {
            line.Append(' ');
            AppendArgument(line, argument);
        }
        return line.ToString();
    }

    // Quotes an argument that needs it; inside the quotes, a run of backslashes is doubled where it ends at a quote
    // (the argument's own, then escaped, or the closing one) and kept as it is anywhere else.
    private static void AppendArgument(StringBuilder line, string argument)
    {
        if (argument.Length > 0 && argument.AsSpan().IndexOfAny(" \t\n\v\"") < 0)
        {
            line.Append(argument);
            return;
        }

        line.Append('"');
        int i = 0;
        while (true)
        {
            int backslashes = 0;
            while (i < argument.Length && argument[i] == '\\')
            {
                i++;
                backslashes++;
            }

            if (i == argument.Length)
            {
                line.Append('\\', backslashes * 2);
                break;
            }

            if (argument[i] == '"')
                line.Append('\\', backslashes * 2 + 1).Append('"');
            else
                line.Append('\\', backslashes).Append(argument[i]);
            i++;
        }
        line.Append('"');
    }
}

/// <summary>The Windows half of <see cref="ChildProcess"/>: <c>CreateProcessW</c> with an explicit inherited-handle list.</summary>
[SupportedOSPlatform("windows")]
internal static unsafe partial class WindowsChildProcess
{
    private const int HandleFlagInherit = 0x1;
    private const int StartfUseStdHandles = 0x100;
    private const int ExtendedStartupInfoPresent = 0x80000;
    private const int CreateUnicodeEnvironment = 0x400;
    private const int CreateNoWindow = 0x08000000;
    private const nuint ProcThreadAttributeHandleList = 0x20002;
    private const uint WaitTimeout = 0x102;
    private const uint WaitFailed = 0xFFFFFFFF;
    private const int Infinite = -1;

    internal static ChildProcessResult Run(string fileName, IReadOnlyList<string> arguments, IReadOnlyDictionary<string, string> environment,
        ReadOnlyMemory<byte> standardInput, TimeSpan timeout, Action? started)
    {
        IntPtr inputRead = 0, inputWrite = 0, outputRead = 0, outputWrite = 0, attributes = 0, process = 0;
        try
        {
            // Both pipes are made inheritable, then this process's ends are made not to be: only the child's ends can
            // cross, and only because the handle list below names them.
            var inheritable = new SecurityAttributes { Length = sizeof(SecurityAttributes), InheritHandle = 1 };
            Check(CreatePipe(out inputRead, out inputWrite, &inheritable, 0), nameof(CreatePipe));
            Check(SetHandleInformation(inputWrite, HandleFlagInherit, 0), nameof(SetHandleInformation));
            Check(CreatePipe(out outputRead, out outputWrite, &inheritable, 0), nameof(CreatePipe));
            Check(SetHandleInformation(outputRead, HandleFlagInherit, 0), nameof(SetHandleInformation));

            nuint size = 0;
            _ = InitializeProcThreadAttributeList(0, 1, 0, ref size); // fails, reporting the size it needs
            attributes = Marshal.AllocHGlobal((nint)size);
            Check(InitializeProcThreadAttributeList(attributes, 1, 0, ref size), nameof(InitializeProcThreadAttributeList));
            IntPtr* inherited = stackalloc IntPtr[2] { inputRead, outputWrite };
            Check(UpdateProcThreadAttribute(attributes, 0, ProcThreadAttributeHandleList, inherited, (nuint)(2 * sizeof(IntPtr)), 0, 0),
                nameof(UpdateProcThreadAttribute));

            var startup = new StartupInfoEx
            {
                StartupInfo = new StartupInfo
                {
                    Size = sizeof(StartupInfoEx),
                    Flags = StartfUseStdHandles,
                    StdInput = inputRead,
                    StdOutput = outputWrite,
                    StdError = outputWrite,
                },
                AttributeList = attributes,
            };
            char[] commandLine = [.. ChildProcess.CommandLine(fileName, arguments), '\0'];
            string block = EnvironmentBlock(environment);
            ProcessInformation info;
            fixed (char* application = fileName)
            fixed (char* command = commandLine)
            fixed (char* environmentBlock = block)
            {
                Check(CreateProcess(application, command, 0, 0, true,
                    ExtendedStartupInfoPresent | CreateUnicodeEnvironment | CreateNoWindow, environmentBlock, null, &startup, &info),
                    $"CreateProcessW({fileName})");
            }
            process = info.Process;
            CloseHandle(info.Thread);

            // The child has its own copies now; this process's would keep the output pipe open after the child exits.
            CloseHandle(inputRead);
            inputRead = 0;
            CloseHandle(outputWrite);
            outputWrite = 0;

            var output = new StringBuilder();
            var outputStream = new FileStream(new SafeFileHandle(outputRead, ownsHandle: true), FileAccess.Read, 1);
            outputRead = 0;
            var reader = new Thread(() =>
            {
                using var text = new StreamReader(outputStream, Encoding.UTF8);
                char[] buffer = new char[4096];
                int read;
                while ((read = text.Read(buffer)) > 0)
                {
                    lock (output)
                        output.Append(buffer, 0, read);
                }
            })
            { IsBackground = true, Name = "child process output" };
            reader.Start();

            using (var inputStream = new FileStream(new SafeFileHandle(inputWrite, ownsHandle: true), FileAccess.Write, 1))
            {
                inputWrite = 0;
                if (!ChildProcess.Write(inputStream, standardInput))
                {
                    lock (output)
                        output.AppendLine(ChildProcess.InputRefused);
                }
            }

            started?.Invoke();
            uint waited = WaitForSingleObject(process, (int)Math.Min(timeout.TotalMilliseconds, int.MaxValue - 1));
            if (waited == WaitFailed)
                throw new InvalidOperationException($"WaitForSingleObject failed: error {Marshal.GetLastPInvokeError()}.");
            bool timedOut = waited == WaitTimeout;
            if (timedOut)
            {
                _ = TerminateProcess(process, 1);
                _ = WaitForSingleObject(process, Infinite);
            }
            Check(GetExitCodeProcess(process, out int exitCode), nameof(GetExitCodeProcess));
            // The output ends when the last holder of the pipe's write end exits. Only a killed child's own children can
            // outlive it, so after a kill the wait is bounded, and what arrived by then is the output.
            if (timedOut)
                reader.Join(TimeSpan.FromSeconds(10));
            else
                reader.Join();
            lock (output)
                return new ChildProcessResult(timedOut ? -1 : exitCode, timedOut, output.ToString());
        }
        finally
        {
            foreach (IntPtr handle in (ReadOnlySpan<IntPtr>)[inputRead, inputWrite, outputRead, outputWrite, process])
            {
                if (handle != 0)
                    CloseHandle(handle);
            }
            if (attributes != 0)
            {
                DeleteProcThreadAttributeList(attributes);
                Marshal.FreeHGlobal(attributes);
            }
        }
    }

    // This process's environment with the child's variables over it, as CreateProcessW's Unicode block: name=value
    // entries, each ending in a NUL, sorted by name without regard to case, then one more NUL.
    private static string EnvironmentBlock(IReadOnlyDictionary<string, string> overrides)
    {
        var variables = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
            variables[(string)entry.Key] = (string?)entry.Value ?? string.Empty;
        foreach ((string name, string value) in overrides)
            variables[name] = value;

        var block = new StringBuilder();
        foreach ((string name, string value) in variables)
            block.Append(name).Append('=').Append(value).Append('\0');
        return block.Append('\0').ToString();
    }

    private static void Check(bool succeeded, string call)
    {
        if (!succeeded)
            throw new InvalidOperationException($"{call} failed: error {Marshal.GetLastPInvokeError()}.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        public int InheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        public int Size;
        public IntPtr Reserved;
        public IntPtr Desktop;
        public IntPtr Title;
        public int X;
        public int Y;
        public int XSize;
        public int YSize;
        public int XCountChars;
        public int YCountChars;
        public int FillAttribute;
        public int Flags;
        public short ShowWindow;
        public short Reserved2Size;
        public IntPtr Reserved2;
        public IntPtr StdInput;
        public IntPtr StdOutput;
        public IntPtr StdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx
    {
        public StartupInfo StartupInfo;
        public IntPtr AttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr Process;
        public IntPtr Thread;
        public int ProcessId;
        public int ThreadId;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreatePipe(out IntPtr readPipe, out IntPtr writePipe, SecurityAttributes* attributes, int size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetHandleInformation(IntPtr handle, int mask, int flags);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool InitializeProcThreadAttributeList(IntPtr attributeList, int attributeCount, int flags, ref nuint size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UpdateProcThreadAttribute(IntPtr attributeList, int flags, nuint attribute, void* value, nuint size,
        IntPtr previousValue, IntPtr returnSize);

    [LibraryImport("kernel32.dll")]
    private static partial void DeleteProcThreadAttributeList(IntPtr attributeList);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateProcessW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateProcess(char* applicationName, char* commandLine, IntPtr processAttributes, IntPtr threadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, int creationFlags, char* environment, char* currentDirectory,
        StartupInfoEx* startupInfo, ProcessInformation* processInformation);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial uint WaitForSingleObject(IntPtr handle, int milliseconds);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetExitCodeProcess(IntPtr process, out int exitCode);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TerminateProcess(IntPtr process, uint exitCode);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr handle);
}
