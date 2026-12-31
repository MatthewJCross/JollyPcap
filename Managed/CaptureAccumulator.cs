using System.Diagnostics;

namespace JollyPcap.Managed
{
    public sealed record CaptureSnapshot(long Revision, IReadOnlyList<EthernetFrame> Frames,
        ulong Received, ulong Transmitted, ulong CapturedBytes, ulong OriginalBytes,
        ulong Truncated, ulong Dropped, ulong Evicted, double ElapsedSeconds)
    {
        public ulong Records => Received + Transmitted;
        public double RecordsPerSecond => ElapsedSeconds > 0 ? Records / ElapsedSeconds : 0;
        public double CapturedBytesPerSecond => ElapsedSeconds > 0 ? CapturedBytes / ElapsedSeconds : 0;
        public double ObservedDropPercent => Records == 0 && Dropped == 0 ? 0 : 100.0 * Dropped / ((double)Records + Dropped);
    }

    // A bounded, thread-safe history. The reader never waits for WPF rendering.
    // Evictions count records removed from the retained history, not network loss.
    public sealed class CaptureAccumulator
    {
        private readonly object _sync = new();
        private readonly Queue<EthernetFrame> _frames;
        private readonly int _capacity;
        private readonly Stopwatch _elapsed = Stopwatch.StartNew();
        private long _revision;
        private ulong _rx;
        private ulong _tx;
        private ulong _capturedBytes;
        private ulong _originalBytes;
        private ulong _truncated;
        private ulong _dropped;
        private ulong _evicted;

        public CaptureAccumulator(int capacity = 1000)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(capacity);
            _capacity = capacity;
            _frames = new Queue<EthernetFrame>(capacity);
        }

        public void Add(CaptureBatch batch)
        {
            lock (_sync)
            {
                if (batch.Frames.Any(frame => frame.Direction is not (PacketDirection.Receive or PacketDirection.Transmit)))
                {
                    throw new ArgumentException("Live capture history requires RX/TX directions.", nameof(batch));
                }

                // An inactive batch may follow the driver's capture reset.
                _dropped = Math.Max(_dropped, batch.Dropped);
                foreach (EthernetFrame frame in batch.Frames)
                {
                    if (frame.Direction == PacketDirection.Receive)
                    {
                        _rx++;
                    }
                    else
                    {
                        _tx++;
                    }

                    _capturedBytes += (ulong)frame.Data.Length;
                    _originalBytes += frame.OriginalLength;
                    if (frame.Truncated)
                    {
                        _truncated++;
                    }

                    if (_frames.Count == _capacity)
                    {
                        _frames.Dequeue();
                        _evicted++;
                    }

                    _frames.Enqueue(frame);
                }

                if (batch.Frames.Count != 0)
                {
                    _revision++;
                }
            }
        }

        public CaptureSnapshot Snapshot()
        {
            lock (_sync)
            {
                return new CaptureSnapshot(_revision, _frames.ToArray(), _rx, _tx, _capturedBytes, _originalBytes, _truncated, _dropped, _evicted, _elapsed.Elapsed.TotalSeconds);
            }
        }

        public void ClearDisplay()
        {
            lock (_sync)
            {
                _frames.Clear();
                _evicted = 0;
                _revision++;
            }
        }

        public void StopTiming()
        {
            lock (_sync)
            {
                _elapsed.Stop();
            }
        }
    }
}
