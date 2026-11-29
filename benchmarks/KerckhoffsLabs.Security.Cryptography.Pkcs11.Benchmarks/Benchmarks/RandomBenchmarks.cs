using BenchmarkDotNet.Attributes;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Infrastructure;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Benchmarks.Benchmarks;

/// <summary>
/// C_GenerateRandom: <see cref="Pkcs11Session.GenerateRandom(int)"/> (new byte[] per call) and
/// <see cref="Pkcs11Session.GenerateRandom(Span{byte})"/> (caller's buffer) vs. raw into a pinned buffer.
/// </summary>
[MemoryDiagnoser]
[ExceptionDiagnoser]
public abstract unsafe class RandomBenchmarks
{
    protected abstract Backend Backend { get; }

    [Params(32, 1024, 65536)]
    public int Size { get; set; }

    private BenchFixture _f = null!;
    private byte[] _buffer = null!;
    private byte* _p;

    [GlobalSetup]
    public void Setup()
    {
        _f = BenchFixture.Open(Backend);
        _buffer = Pinned.Bytes(Size);
        _p = Pinned.Ptr(_buffer);
    }

    [GlobalCleanup]
    public void Cleanup() => _f.Dispose();

    [Benchmark(Baseline = true)]
    public nuint Raw_GenerateRandom() => _f.Raw.GenerateRandom(_f.RawSession, _p, (nuint)Size);

    [Benchmark]
    public byte[] Wrapper_GenerateRandom_Array() => _f.Session.GenerateRandom(Size);

    [Benchmark]
    public void Wrapper_GenerateRandom_Span() => _f.Session.GenerateRandom(_buffer.AsSpan());
}

public class Noop_Random : RandomBenchmarks
{
    protected override Backend Backend => Backend.Noop;
}

[MediumRunJob]
public class SoftHsm_Random : RandomBenchmarks
{
    protected override Backend Backend => Backend.SoftHsm;
}
