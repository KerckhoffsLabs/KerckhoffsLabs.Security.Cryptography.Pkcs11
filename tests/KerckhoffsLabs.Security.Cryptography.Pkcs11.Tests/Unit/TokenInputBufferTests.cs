using System.Buffers;
using KerckhoffsLabs.Security.Cryptography.Pkcs11.Algorithms;

namespace KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.Unit;

/// <summary>
/// <see cref="TokenInputBuffer"/>, the buffer the hash and HMAC adapters collect their input in: it holds what was
/// written, in order, and no array it lets go of still holds any of it — after a growth, a reset or a dispose.
/// </summary>
/// <remarks>
/// The buffer runs over a <see cref="RecordingPool"/>, which hands out new (zeroed) arrays and never reuses one,
/// so any non-zero byte left in an array is input the buffer failed to zero.
/// </remarks>
public sealed class TokenInputBufferTests
{
    private const byte Secret = 0xA5;

    [Fact]
    public void Append_AcrossGrowths_KeepsTheInputInOrder_AndZeroesEachOutgrownArray()
    {
        var pool = new RecordingPool();
        using var buffer = new TokenInputBuffer(pool);
        byte[] expected = Input(5_000);

        foreach (byte[] chunk in expected.Chunk(37))
            buffer.Append(chunk);

        Assert.Equal(expected, buffer.Written.ToArray());
        Assert.True(pool.Rented.Count > 2, $"expected several growths, saw {pool.Rented.Count} rents");
        Assert.Equal(pool.Rented.Take(pool.Rented.Count - 1), pool.Returned);
        Assert.All(pool.Returned, AssertZero);
    }

    [Fact]
    public void Reset_ZeroesTheInput_AndKeepsTheArrayForTheNextInput()
    {
        var pool = new RecordingPool();
        using var buffer = new TokenInputBuffer(pool);
        buffer.Append(Input(300));
        byte[] array = Assert.Single(pool.Rented);

        buffer.Reset();

        Assert.True(buffer.Written.IsEmpty);
        AssertZero(array);

        buffer.Append([1, 2, 3]);
        Assert.Equal([1, 2, 3], buffer.Written.ToArray());
        Assert.Same(array, Assert.Single(pool.Rented));
    }

    [Fact]
    public void Dispose_ZeroesTheInput_AndReturnsEveryArray()
    {
        var pool = new RecordingPool();
        var buffer = new TokenInputBuffer(pool);
        buffer.Append(Input(1_000));

        buffer.Dispose();

        Assert.True(buffer.Written.IsEmpty);
        Assert.Equal(pool.Rented, pool.Returned);
        Assert.All(pool.Returned, AssertZero);
    }

    [Fact]
    public void Append_Nothing_RentsNothing()
    {
        var pool = new RecordingPool();
        using var buffer = new TokenInputBuffer(pool);

        buffer.Append([]);

        Assert.True(buffer.Written.IsEmpty);
        Assert.Empty(pool.Rented);
    }

    [Fact]
    public void AppendFrom_ReadsTheStreamToItsEnd_AndZeroesEachOutgrownArray()
    {
        var pool = new RecordingPool();
        using var buffer = new TokenInputBuffer(pool);
        byte[] expected = Input(3_000);
        buffer.Append([Secret]);
        using var trickle = new TrickleStream(expected, maxRead: 7);

        buffer.AppendFrom(trickle);

        Assert.Equal([Secret, .. expected], buffer.Written.ToArray());
        Assert.True(pool.Rented.Count > 2, $"expected several growths, saw {pool.Rented.Count} rents");
        Assert.All(pool.Returned, AssertZero);
    }

    [Fact]
    public void AppendFrom_AReadThatFails_LeavesNothingOfItInTheBuffer()
    {
        var pool = new RecordingPool();
        using var buffer = new TokenInputBuffer(pool);
        buffer.Append([1, 2, 3]);
        using var failing = new FailingStream();

        Assert.Throws<IOException>(() => buffer.AppendFrom(failing));

        // What was there before stays; what the failed read wrote past it is zeroed.
        Assert.Equal([1, 2, 3], buffer.Written.ToArray());
        Assert.All(pool.Rented[^1].Skip(3), b => Assert.Equal(0, b));
    }

    private static byte[] Input(int length)
    {
        byte[] input = new byte[length];
        for (int i = 0; i < input.Length; i++)
            input[i] = (byte)(i % 251 + 1); // never zero, so a byte left behind shows
        return input;
    }

    private static void AssertZero(byte[] array)
        => Assert.True(array.All(b => b == 0), $"a {array.Length}-byte array still holds input");

    // Hands out a new array per rent and keeps both lists, so a test can see what the buffer gave back.
    private sealed class RecordingPool : ArrayPool<byte>
    {
        public List<byte[]> Rented { get; } = [];

        public List<byte[]> Returned { get; } = [];

        public override byte[] Rent(int minimumLength)
        {
            byte[] array = new byte[minimumLength];
            Rented.Add(array);
            return array;
        }

        public override void Return(byte[] array, bool clearArray = false) => Returned.Add(array);
    }

    // Returns at most maxRead bytes per read, so the buffer fills and grows many times.
    private sealed class TrickleStream(byte[] data, int maxRead) : MemoryStream(data)
    {
        public override int Read(Span<byte> buffer) => base.Read(buffer[..Math.Min(buffer.Length, maxRead)]);
    }

    // Writes into the whole span it is given, then fails, as a read can after part of its work.
    private sealed class FailingStream : MemoryStream
    {
        public override int Read(Span<byte> buffer)
        {
            buffer.Fill(Secret);
            throw new IOException("the read failed");
        }
    }
}
