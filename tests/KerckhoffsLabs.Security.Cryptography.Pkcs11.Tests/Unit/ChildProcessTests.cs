using System.Diagnostics;
using System.Runtime.InteropServices;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

/// <summary>
/// <see cref="ChildProcess"/>: its child gets its pipes and nothing else, so a file a module in this process opened
/// through the C runtime can be deleted while the child runs.
/// </summary>
/// <remarks>
/// These run alone (<see cref="ChildProcessCollection"/>): a test elsewhere that starts a process through
/// <see cref="Process.Start(ProcessStartInfo)"/> while one of these holds an inheritable file would hand that file to
/// its child, which is the very leak the control demonstrates, and the file could not be deleted.
/// </remarks>
[Collection(ChildProcessCollection.Name)]
public sealed partial class ChildProcessTests
{
    private const int ORdWr = 0x0002;
    private const int OCreat = 0x0100;
    private const int OBinary = 0x8000;
    private const int ShDenyNo = 0x40;
    private const int SIReadWrite = 0x0100 | 0x0080;

    // A child that runs for about two seconds and starts no process of its own.
    private static string Ping => Path.Join(Environment.SystemDirectory, "PING.EXE");

    private static string Cmd => Path.Join(Environment.SystemDirectory, "cmd.exe");

    [Theory]
    [InlineData("plain", "plain")]
    [InlineData("two words", "\"two words\"")]
    [InlineData("", "\"\"")]
    [InlineData("a\"b", "\"a\\\"b\"")]
    [InlineData(@"C:\dir\file", @"C:\dir\file")]
    [InlineData(@"C:\a dir\", "\"C:\\a dir\\\\\"")]
    [InlineData("a\\\"b c", "\"a\\\\\\\"b c\"")]
    public void CommandLine_QuotesAnArgumentSoItParsesBackWhole(string argument, string quoted)
        => Assert.Equal($"prog {quoted}", ChildProcess.CommandLine("prog", [argument]));

    [Fact]
    public void Run_GivesTheChildItsInputAndVariables_AndReturnsItsOutputAndExitCode()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Runs cmd.exe.");

        ChildProcessResult result = ChildProcess.Run(Cmd, ["/v:on", "/c", "set /p line=& echo [!line!] %KL_CHILD_PROCESS_TEST%& exit /b 7"],
            new Dictionary<string, string> { ["KL_CHILD_PROCESS_TEST"] = "from the parent" }, "a line of input\n"u8.ToArray(),
            TimeSpan.FromSeconds(30));

        Assert.False(result.TimedOut, result.Output);
        Assert.Equal(7, result.ExitCode);
        Assert.Contains("[a line of input] from the parent", result.Output, StringComparison.Ordinal);
    }

    [Fact]
    public void Run_SaysSoWhenTheChildExitsWithoutReadingItsInput()
    {
        // More than a pipe holds, so the write is still under way when the child exits.
        byte[] input = new byte[4 * 1024 * 1024];
        (string fileName, string[] arguments) = OperatingSystem.IsWindows() ? (Cmd, new[] { "/c", "exit 3" }) : ("/bin/sh", new[] { "-c", "exit 3" });

        ChildProcessResult result = ChildProcess.Run(fileName, arguments, new Dictionary<string, string>(), input, TimeSpan.FromSeconds(30));

        Assert.False(result.TimedOut, result.Output);
        Assert.Equal(3, result.ExitCode);
        Assert.Contains(ChildProcess.InputRefused, result.Output, StringComparison.Ordinal);
    }

    [Fact]
    public void Run_KillsAChildThatOutlivesItsTimeout()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Runs PING.EXE.");

        var clock = Stopwatch.StartNew();
        ChildProcessResult result = ChildProcess.Run(Ping, ["-n", "60", "127.0.0.1"], new Dictionary<string, string>(), ReadOnlyMemory<byte>.Empty,
            TimeSpan.FromSeconds(1));

        Assert.True(result.TimedOut);
        Assert.InRange(clock.Elapsed, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(30));
    }

    /// <summary>
    /// The control: a child that <see cref="Process.Start(ProcessStartInfo)"/> starts holds a copy of a C runtime file
    /// handle this process had open, so the file cannot be deleted until the child exits. This is how SoftHSMv2's
    /// <c>C_DestroyObject</c> failed with <c>CKR_FUNCTION_FAILED</c> on Windows while another test's probe child ran.
    /// Fails once .NET stops handing a child every inheritable handle, and then <see cref="ChildProcess"/> can go.
    /// </summary>
    [Fact]
    public void ProcessStart_HandsTheChildAFileThisProcessOpened_SoTheFileCannotBeDeleted()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows refuses to delete a file another process holds open.");

        string path = Path.Join(Path.GetTempPath(), $"child-process-{Guid.NewGuid():N}.bin");
        int file = OpenInheritable(path);
        var start = new ProcessStartInfo(Ping)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        start.ArgumentList.Add("-n");
        start.ArgumentList.Add("3");
        start.ArgumentList.Add("127.0.0.1");
        try
        {
            using Process child = Process.Start(start)!;
            Assert.Equal(0, Close(file));
            file = -1;

            Exception? whileTheChildRuns = Record.Exception(() => File.Delete(path));
            child.WaitForExit();

            Assert.IsType<IOException>(whileTheChildRuns);
        }
        finally
        {
            if (file >= 0)
                _ = Close(file);
            File.Delete(path);
        }
    }

    [Fact]
    public void Run_KeepsAFileThisProcessOpenedFromTheChild_SoTheFileCanBeDeleted()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows refuses to delete a file another process holds open.");

        string path = Path.Join(Path.GetTempPath(), $"child-process-{Guid.NewGuid():N}.bin");
        int file = OpenInheritable(path);
        Exception? whileTheChildRuns = null;
        try
        {
            ChildProcessResult result = ChildProcess.Run(Ping, ["-n", "3", "127.0.0.1"], new Dictionary<string, string>(), ReadOnlyMemory<byte>.Empty,
                TimeSpan.FromSeconds(30), started: () =>
                {
                    Assert.Equal(0, Close(file));
                    file = -1;
                    whileTheChildRuns = Record.Exception(() => File.Delete(path));
                });

            Assert.False(result.TimedOut, result.Output);
            Assert.Null(whileTheChildRuns);
            Assert.False(File.Exists(path));
        }
        finally
        {
            if (file >= 0)
                _ = Close(file);
            File.Delete(path);
        }
    }

    // Opens the file as SoftHSMv2 opens a token object's: through the C runtime, without _O_NOINHERIT.
    private static unsafe int OpenInheritable(string path)
    {
        int descriptor;
        Assert.Equal(0, OpenSecure(&descriptor, path, ORdWr | OCreat | OBinary, ShDenyNo, SIReadWrite));
        return descriptor;
    }

    [LibraryImport("ucrtbase.dll", EntryPoint = "_wsopen_s", StringMarshalling = StringMarshalling.Utf16)]
    private static unsafe partial int OpenSecure(int* descriptor, string path, int openFlags, int shareFlags, int permissions);

    [LibraryImport("ucrtbase.dll", EntryPoint = "_close")]
    private static partial int Close(int descriptor);
}

/// <summary>
/// <see cref="ChildProcessTests"/>: run when no other test runs, so no other test's child can inherit the files they
/// open.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ChildProcessCollection
{
    public const string Name = "ChildProcess";
}
