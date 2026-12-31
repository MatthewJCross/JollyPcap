using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using Microsoft.Win32;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using JollyPcap.Managed;
using JollyPcapStudio.Commands;
using JollyPcapStudio.Models;

namespace JollyPcapStudio.ViewModels
{
    public sealed class MainViewModel : INotifyPropertyChanged
    {
        private JpcapSession? _session;
        private CancellationTokenSource? _captureCancellation;
        private Task? _captureTask;
        private AdapterInfo? _selectedAdapter;
        private PacketRow? _selectedPacket;
        private bool _busy;
        private bool _capturing;
        private bool _isolated;
        private string _labDestination = "FF:FF:FF:FF:FF:FF";
        private string _labEtherType = "88B5";
        private string _labPayload = "4A 50 43 41 50";
        private string _etherType = "88A4";
        private string _status = "Disconnected. Connect to the test driver in the isolated VM.";
        private string _probeStatus = "No transmit status.";
        private CaptureAccumulator? _accumulator;
        private IReadOnlyList<PacketRow> _allPackets = Array.Empty<PacketRow>();
        private PcapCapture? _offlineCapture;
        private string _displayFilter = "";
        private string _protocolMix = "No retained frames.";
        private long _offlineBytes;
        private int _offlineTruncated;
        private string _offlineName = "";
        private CaptureSnapshot? _snapshot;
        private TransmitStatus? _workerTx;
        private long _displayRevision = -1;
        private ushort _activeEtherType;
        private TransmitStatus? _lastTx;

        public event PropertyChangedEventHandler? PropertyChanged;

        public ObservableCollection<AdapterInfo> Adapters { get; } = new();
        public IReadOnlyList<PacketRow> Packets { get; private set; } = Array.Empty<PacketRow>();

        public ICommand ConnectCommand { get; }
        public ICommand DisconnectCommand { get; }
        public ICommand RefreshCommand { get; }
        public ICommand StartCommand { get; }
        public ICommand StopCommand { get; }
        public ICommand ProbeCommand { get; }
        public ICommand LabSendCommand { get; }
        public ICommand ClearCommand { get; }
        public ICommand ExportCommand { get; }
        public ICommand OpenCommand { get; }

        public MainViewModel()
        {
            ConnectCommand = new AsyncCommand(() => RunOperationAsync(ConnectAsync), () => !Busy && !Connected);
            DisconnectCommand = new AsyncCommand(() => RunOperationAsync(DisconnectAsync), () => !Busy && Connected);
            RefreshCommand = new AsyncCommand(() => RunOperationAsync(RefreshAsync), () => CanConfigure);
            StartCommand = new AsyncCommand(() => RunOperationAsync(StartAsync), () => CanConfigure && SelectedAdapter?.Running == true);
            StopCommand = new AsyncCommand(() => RunOperationAsync(StopAsync), () => !Busy && IsCapturing);
            ProbeCommand = new AsyncCommand(() => RunOperationAsync(ProbeAsync), () => !Busy && IsCapturing && Isolated && SelectedAdapter?.ProbeAvailable == true && (_activeEtherType == 0 || _activeEtherType == JpcapSession.EtherCatType) && _lastTx?.Pending != true);
            LabSendCommand = new AsyncCommand(() => RunOperationAsync(SendLabAsync), () => CanSendLab);
            ClearCommand = new AsyncCommand(ClearAsync, () => !Busy);
            ExportCommand = new AsyncCommand(() => RunOperationAsync(ExportAsync), () => !Busy && !IsCapturing && _allPackets.Count != 0);
            OpenCommand = new AsyncCommand(() => RunOperationAsync(OpenAsync), () => !Busy && !Connected && !IsCapturing);
        }

        public bool Connected => _session != null;
        public bool IsOffline => _offlineCapture != null;
        public string ModeLabel => IsOffline ? $"Offline PCAP: {_offlineName}" : Connected ? "Live adapter" : "Disconnected";
        public string ClearLabel => IsOffline ? "Close PCAP" : "Clear display";
        public bool CanSendLab => !Busy && IsCapturing && Isolated && SelectedAdapter?.ProbeAvailable == true &&
            TryGetLabType(out ushort type) && (_activeEtherType == 0 || _activeEtherType == type) && _lastTx?.Pending != true;

        public string LabHint
        {
            get
            {
                if (IsOffline || !Connected)
                {
                    return "Lab TX requires a live connected adapter.";
                }

                if (!IsCapturing)
                {
                    return "Start capture with 0000 or the matching lab EtherType to enable lab TX.";
                }

                if (!Isolated)
                {
                    return "Confirm Isolated test VM before sending a lab frame.";
                }

                if (SelectedAdapter?.ProbeAvailable != true)
                {
                    return "This adapter does not support diagnostic transmission.";
                }

                if (!TryGetLabType(out ushort type) || (_activeEtherType != 0 && _activeEtherType != type))
                {
                    return "Use lab type 88B5 or 88B6; the active capture filter must be 0000 or match.";
                }

                return _lastTx?.Pending == true ? "Waiting for NDIS completion." : "One lab frame per request; verify delivery on a separate receiver.";
            }
        }

        private bool TryGetLabType(out ushort type)
        {
            return ushort.TryParse(LabEtherType.Trim(), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out type) &&
                (type == JpcapSession.LabEtherType1 || type == JpcapSession.LabEtherType2);
        }

        public string DisplayFilter
        {
            get => _displayFilter;
            set
            {
                _displayFilter = value ?? "";
                Notify();
                ApplyDisplayFilter();
            }
        }

        public string DisplayCount => $"Showing {Packets.Count:N0} of {_allPackets.Count:N0} retained frames";
        public string ProtocolMix => _protocolMix;
        public bool CanConfigure => Connected && !Busy && !IsCapturing;
        public bool Busy
        {
            get => _busy;
            private set
            {
                _busy = value;
                Notify();
                StateChanged();
            }
        }

        public bool IsCapturing
        {
            get => _capturing;
            private set
            {
                _capturing = value;
                Notify();
                StateChanged();
            }
        }

        public AdapterInfo? SelectedAdapter
        {
            get => _selectedAdapter;
            set
            {
                _selectedAdapter = value;
                Notify();
                StateChanged();
            }
        }

        public PacketRow? SelectedPacket
        {
            get => _selectedPacket;
            set
            {
                _selectedPacket = value;
                Notify();
                Notify(nameof(SelectedHex));
                Notify(nameof(SelectedDetails));
            }
        }

        public string SelectedHex => SelectedPacket?.HexDump() ?? "Select a captured frame.";
        public string SelectedDetails => SelectedPacket?.Analysis.Details ?? "Select a frame to inspect its headers.";
        public string EtherTypeText
        {
            get => _etherType;
            set
            {
                _etherType = value;
                Notify();
            }
        }

        public bool Isolated
        {
            get => _isolated;
            set
            {
                _isolated = value;
                Notify();
                StateChanged();
            }
        }

        public string LabDestination
        {
            get => _labDestination;
            set
            {
                _labDestination = value;
                Notify();
            }
        }

        public string LabEtherType
        {
            get => _labEtherType;
            set
            {
                _labEtherType = value;
                Notify();
                StateChanged();
            }
        }

        public string LabPayload
        {
            get => _labPayload;
            set
            {
                _labPayload = value;
                Notify();
            }
        }

        public string Status
        {
            get => _status;
            private set
            {
                _status = value;
                Notify();
            }
        }

        public string ProbeStatus
        {
            get => _probeStatus;
            private set
            {
                _probeStatus = value;
                Notify();
            }
        }

        public string Statistics => IsOffline
            ? $"File records: {_allPackets.Count:N0}    Direction / adapter: not stored in classic PCAP    Captured bytes: {_offlineBytes:N0}"
            : $"RX: {(_snapshot?.Received ?? 0):N0}    TX: {(_snapshot?.Transmitted ?? 0):N0}    Driver capture drops: {(_snapshot?.Dropped ?? 0):N0}    Display evictions: {(_snapshot?.Evicted ?? 0):N0}";
        public string Rates => IsOffline
            ? $"Truncated: {_offlineTruncated:N0}    Input timestamps: {(_offlineCapture!.NanosecondTimestamps ? "nanoseconds (rounded down to 100 ns)" : "microseconds")}    No live drop or rate data"
            : $"Average read rate: {(_snapshot?.RecordsPerSecond ?? 0):N1} records/s    {(_snapshot?.CapturedBytesPerSecond ?? 0):N0} captured B/s    Truncated: {(_snapshot?.Truncated ?? 0):N0}    Observed drop ratio: {(_snapshot?.ObservedDropPercent ?? 0):N2}%";

        private void Notify([CallerMemberName] string? property = null)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(property));
        }

        private void StateChanged()
        {
            Notify(nameof(Connected));
            Notify(nameof(CanConfigure));
            Notify(nameof(IsOffline));
            Notify(nameof(ModeLabel));
            Notify(nameof(ClearLabel));
            Notify(nameof(CanSendLab));
            Notify(nameof(LabHint));
            CommandManager.InvalidateRequerySuggested();
        }

        private async Task RunOperationAsync(Func<Task> operation)
        {
            if (Busy)
            {
                return;
            }

            Busy = true;
            try
            {
                await operation();
            }
            catch (Exception exception)
            {
                Status = exception.Message;
            }
            finally
            {
                Busy = false;
            }
        }

        private async Task ConnectAsync()
        {
            JpcapSession candidate = await Task.Run(JpcapSession.Open);
            AdapterListing listing;
            try
            {
                listing = await Task.Run(candidate.ListAdapters);
            }
            catch
            {
                candidate.Dispose();
                throw;
            }

            if (IsOffline)
            {
                CloseOffline();
            }

            _session = candidate;
            ApplyListing(listing);
            StateChanged();
        }

        private async Task RefreshAsync()
        {
            AdapterListing listing = await Task.Run(_session!.ListAdapters);
            ApplyListing(listing);
        }

        private void ApplyListing(AdapterListing listing)
        {
            uint? selected = SelectedAdapter?.Id;
            Adapters.Clear();
            foreach (AdapterInfo adapter in listing.Adapters)
            {
                Adapters.Add(adapter);
            }

            SelectedAdapter = Adapters.FirstOrDefault(adapter => adapter.Id == selected) ?? Adapters.FirstOrDefault(adapter => adapter.Running) ?? Adapters.FirstOrDefault();
            _lastTx = null;
            ProbeStatus = "No transmit status.";
            Status = $"Connected: {Adapters.Count} of {listing.Total} attached adapters.";
        }

        private async Task StartAsync()
        {
            string text = EtherTypeText.Trim();
            if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                text = text[2..];
            }

            if (!ushort.TryParse(text, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ushort etherType))
            {
                throw new InvalidOperationException("Enter a hexadecimal EtherType (88A4 for EtherCAT; 0000 for all).");
            }

            JpcapSession session = _session!;
            AdapterInfo adapter = SelectedAdapter!;
            // A previous capture may have stopped because its adapter disappeared.
            await EndPollingAsync();
            await Task.Run(() => session.StartCapture(adapter.Id, etherType));
            _activeEtherType = etherType;
            DisplayFilter = "";
            _accumulator = new CaptureAccumulator();
            _displayRevision = -1;
            _workerTx = null;
            ApplySnapshot(_accumulator.Snapshot());
            _lastTx = null;
            ProbeStatus = "No transmit status.";
            IsCapturing = true;
            Status = $"Capturing on adapter {adapter.Id}.";
            _captureCancellation = new CancellationTokenSource();
            _captureTask = CaptureLoopAsync(session, adapter, _accumulator, _captureCancellation.Token);
        }

        private async Task CaptureLoopAsync(JpcapSession session, AdapterInfo adapter, CaptureAccumulator accumulator, CancellationToken token)
        {
            // The reader runs independently of the UI refresh cadence. The
            // accumulator keeps only the most recent 1,000 frame copies.
            Task<bool> worker = Task.Run(() => ReadWorkerAsync(session, adapter, accumulator, token));
            try
            {
                while (!worker.IsCompleted)
                {
                    await Task.WhenAny(worker, Task.Delay(125));
                    ApplySnapshot(accumulator.Snapshot());
                    TransmitStatus? state = Volatile.Read(ref _workerTx);
                    if (state != null && state != _lastTx)
                    {
                        ApplyTxStatus(state);
                    }
                }

                bool active = await worker;
                if (!active && !token.IsCancellationRequested)
                {
                    Status = "The driver stopped capture. Refresh the adapter list.";
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                // Stop/disconnect performs the final STOP after this task ends.
            }
            catch (Exception exception)
            {
                Status = $"Capture stopped: {exception.Message}";
                _captureCancellation?.Cancel();
                try
                {
                    await Task.Run(session.StopCapture);
                }
                catch
                {
                    Status += " Disconnect and reconnect before retrying.";
                }
            }
            finally
            {
                // A UI update failure must not leave a device reader running.
                if (!worker.IsCompleted)
                {
                    _captureCancellation?.Cancel();
                    try
                    {
                        await worker;
                    }
                    catch
                    {
                        // Preserve the original error.
                    }
                }

                accumulator.StopTiming();
                ApplySnapshot(accumulator.Snapshot());
                TransmitStatus? finalState = Volatile.Read(ref _workerTx);
                if (finalState != null && finalState != _lastTx)
                {
                    ApplyTxStatus(finalState);
                }

                IsCapturing = false;
            }
        }

        private async Task<bool> ReadWorkerAsync(JpcapSession session, AdapterInfo adapter, CaptureAccumulator accumulator, CancellationToken token)
        {
            long nextTxPoll = 0;
            while (!token.IsCancellationRequested)
            {
                CaptureBatch batch = session.ReadCapture();
                accumulator.Add(batch);
                if (!batch.Active)
                {
                    return false;
                }

                if (adapter.ProbeAvailable && Environment.TickCount64 >= nextTxPoll)
                {
                    TransmitStatus state = session.GetTransmitStatus(adapter.Id);
                    Volatile.Write(ref _workerTx, state);
                    nextTxPoll = Environment.TickCount64 + 500;
                }

                if (batch.Frames.Count == 0)
                {
                    await Task.Delay(1, token).ConfigureAwait(false);
                }
            }

            return true;
        }

        private void ApplySnapshot(CaptureSnapshot snapshot)
        {
            _snapshot = snapshot;
            if (snapshot.Revision != _displayRevision)
            {
                // Reuse existing row objects and replace the list once per
                // refresh instead of raising thousands of collection events.
                Dictionary<EthernetFrame, PacketRow> existing = new(ReferenceEqualityComparer.Instance);
                foreach (PacketRow row in _allPackets)
                {
                    existing[row.Frame] = row;
                }

                SetRows(snapshot.Frames.Select(frame => existing.TryGetValue(frame, out PacketRow? row) && row != null ? row : new PacketRow(frame)).ToArray());
                _displayRevision = snapshot.Revision;
            }

            Notify(nameof(Statistics));
            Notify(nameof(Rates));
        }

        private void SetRows(IReadOnlyList<PacketRow> rows)
        {
            _allPackets = rows;
            _protocolMix = rows.Count == 0 ? "No retained frames." :
                string.Join("   |   ", rows.GroupBy(row => row.Analysis.Protocol)
                    .OrderByDescending(group => group.Count())
                    .ThenBy(group => group.Key)
                    .Select(group => $"{group.Key}: {group.Count():N0}"));
            Notify(nameof(ProtocolMix));
            ApplyDisplayFilter();
        }

        private void ApplyDisplayFilter()
        {
            PacketRow? selected = SelectedPacket;
            string query = DisplayFilter.Trim();
            Packets = query.Length == 0 ? _allPackets : _allPackets.Where(row => row.Matches(query)).ToArray();
            Notify(nameof(Packets));
            SelectedPacket = selected != null && Packets.Contains(selected) ? selected : null;
            Notify(nameof(DisplayCount));
            CommandManager.InvalidateRequerySuggested();
        }

        private async Task OpenAsync()
        {
            OpenFileDialog dialog = new()
            {
                Title = "Open an offline Ethernet PCAP capture",
                Filter = "PCAP capture (*.pcap)|*.pcap|All files (*.*)|*.*",
                CheckFileExists = true,
                Multiselect = false
            };

            if (dialog.ShowDialog() != true)
            {
                return;
            }

            // Parse and decode off the UI thread; leave the current view intact on error.
            var result = await Task.Run(() =>
            {
                using FileStream input = new(dialog.FileName, FileMode.Open, FileAccess.Read, FileShare.Read);
                PcapCapture capture = PcapReader.Read(input);
                PacketRow[] rows = capture.Frames.Select(frame => new PacketRow(frame)).ToArray();
                return (Capture: capture, Rows: rows, Bytes: capture.Frames.Sum(frame => (long)frame.Data.Length),
                    Truncated: capture.Frames.Count(frame => frame.Truncated));
            });

            _accumulator = null;
            _snapshot = null;
            _displayRevision = -1;
            _offlineCapture = result.Capture;
            _offlineName = Path.GetFileName(dialog.FileName);
            _offlineBytes = result.Bytes;
            _offlineTruncated = result.Truncated;
            Isolated = false;
            _lastTx = null;
            ProbeStatus = "Offline inspection only — no device or transmission.";
            _displayFilter = "";
            Notify(nameof(DisplayFilter));
            SetRows(result.Rows);
            Notify(nameof(Statistics));
            Notify(nameof(Rates));
            StateChanged();
            Status = $"Opened {_offlineName}: {result.Rows.Length:N0} records. Export saves all loaded records.";
        }

        private void CloseOffline()
        {
            _offlineCapture = null;
            _offlineName = "";
            _offlineBytes = 0;
            _offlineTruncated = 0;
            _snapshot = null;
            _accumulator = null;
            _displayRevision = -1;
            SetRows(Array.Empty<PacketRow>());
            ProbeStatus = "No transmit status.";
            Notify(nameof(Statistics));
            Notify(nameof(Rates));
            StateChanged();
            Status = "Offline capture closed.";
        }

        private async Task EndPollingAsync()
        {
            if (_captureCancellation != null)
            {
                _captureCancellation.Cancel();
                if (_captureTask != null)
                {
                    await _captureTask;
                }

                _captureCancellation.Dispose();
                _captureCancellation = null;
                _captureTask = null;
            }
        }

        private async Task StopAsync()
        {
            await EndPollingAsync();
            await Task.Run(_session!.StopCapture);
            Status = "Capture stopped.";
        }

        private async Task DisconnectAsync()
        {
            await EndPollingAsync();
            JpcapSession? session = _session;
            _session = null;
            if (session != null)
            {
                await Task.Run(session.Dispose);
            }

            IsCapturing = false;
            SelectedAdapter = null;
            Adapters.Clear();
            Isolated = false;
            _lastTx = null;
            ProbeStatus = "No transmit status.";
            Status = "Disconnected.";
            StateChanged();
        }

        private async Task ProbeAsync()
        {
            JpcapSession session = _session!;
            uint adapterId = SelectedAdapter!.Id;
            byte index = unchecked((byte)Environment.TickCount64);
            // Submit ONE fixed read-only probe. The driver enforces admission
            // and rate limits; the acknowledgement is not a slave response.
            await Task.Run(() => session.SendStatusProbe(adapterId, index));
            ProbeStatus = $"Probe {index:X2} accepted; awaiting NDIS status.";
        }

        private async Task SendLabAsync()
        {
            if (!Isolated || !IsCapturing || SelectedAdapter?.ProbeAvailable != true)
            {
                throw new InvalidOperationException("Start capture on the isolated test adapter first.");
            }

            if (!ushort.TryParse(LabEtherType.Trim(), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ushort etherType) ||
                (etherType != JpcapSession.LabEtherType1 && etherType != JpcapSession.LabEtherType2))
            {
                throw new InvalidOperationException("Use experimental EtherType 88B5 or 88B6.");
            }

            if (_activeEtherType != 0 && _activeEtherType != etherType)
            {
                throw new InvalidOperationException("Start capture with EtherType 0000 or the matching lab EtherType.");
            }

            string[] macParts = LabDestination.Trim().Split(':');
            if (macParts.Length != 6 || macParts.Any(part => part.Length != 2))
            {
                throw new InvalidOperationException("Enter six MAC octets separated by colons.");
            }

            byte[] destination = Convert.FromHexString(string.Concat(macParts));
            string hex = string.Concat(LabPayload.Where(character => !char.IsWhiteSpace(character)));
            if (hex.Length == 0 || hex.Length > JpcapSession.MaxLabPayload * 2 || hex.Length % 2 != 0)
            {
                throw new InvalidOperationException("Enter 1 to 1500 complete hexadecimal payload bytes.");
            }

            byte[] payload = Convert.FromHexString(hex);
            JpcapSession session = _session!;
            uint adapterId = SelectedAdapter!.Id;
            await Task.Run(() => session.SendLabFrame(adapterId, destination, etherType, payload, true));
            ProbeStatus = $"One lab frame accepted (0x{etherType:X4}, {payload.Length} bytes); awaiting NDIS status.";
            Status = "Lab transmission requested. Verify delivery on a separate receiver.";
        }

        private void ApplyTxStatus(TransmitStatus state)
        {
            _lastTx = state;
            string status = state.Pending ? "Pending" : state.Completed == 0 ? "No completion yet" : $"0x{state.LastNdisStatus:X8}";
            ProbeStatus = $"NDIS: {status} | Submitted {state.Submitted} | Completed {state.Completed} | Successful {state.Succeeded}";
            StateChanged();
        }

        private Task ClearAsync()
        {
            if (IsOffline)
            {
                CloseOffline();
            }
            else if (_accumulator != null)
            {
                _accumulator.ClearDisplay();
                ApplySnapshot(_accumulator.Snapshot());
            }

            return Task.CompletedTask;
        }

        private async Task ExportAsync()
        {
            EthernetFrame[] frames = _allPackets.Select(row => row.Frame).ToArray();
            uint snapshotLength = (uint)Math.Max(1600, frames.Max(frame => frame.Data.Length));
            SaveFileDialog dialog = new()
            {
                Title = "Export retained capture records",
                Filter = "PCAP capture (*.pcap)|*.pcap",
                DefaultExt = ".pcap",
                AddExtension = true,
                OverwritePrompt = true,
                FileName = $"JollyPcap-{DateTime.Now:yyyyMMdd-HHmmss}.pcap"
            };

            if (dialog.ShowDialog() != true)
            {
                return;
            }

            await Task.Run(() =>
            {
                using FileStream output = new(dialog.FileName, FileMode.Create, FileAccess.Write, FileShare.None);
                PcapWriter.Write(output, frames, snapshotLength);
            });

            Status = $"Exported {frames.Length:N0} retained records to {dialog.FileName}.";
        }

        public Task ShutdownAsync() => RunOperationAsync(DisconnectAsync);
    }
}
