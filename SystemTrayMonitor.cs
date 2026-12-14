using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

namespace SystemTrayMonitor
{
    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            bool createdNew;
            using (Mutex mutex = new Mutex(true, "Local\\SystemTrayMonitor_SingleInstance", out createdNew))
            {
                if (!createdNew)
                {
                    return; // 이미 실행 중
                }
                try
                {
                    Application.EnableVisualStyles();
                    Application.SetCompatibleTextRenderingDefault(false);
                    using (TrayContext context = new TrayContext())
                    {
                        Application.Run(context);
                    }
                }
                catch (Exception ex)
                {
                    Log.Write("FATAL: " + ex);
                }
            }
        }
    }

    internal static class Log
    {
        private static readonly string LogPath =
            Path.Combine(Application.StartupPath, "SystemTrayMonitor.log");

        public static void Write(string message)
        {
            try
            {
                File.AppendAllText(LogPath,
                    DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " " + message + Environment.NewLine);
            }
            catch
            {
            }
        }
    }

    // CPU 사용률: GetSystemTimes 델타 계산 (작업관리자와 동일한 방식)
    internal sealed class CpuMeter
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetSystemTimes(out long lpIdleTime, out long lpKernelTime, out long lpUserTime);

        private long _lastIdle;
        private long _lastKernel;
        private long _lastUser;
        private bool _initialized;

        public double Read()
        {
            long idle, kernel, user;
            if (!GetSystemTimes(out idle, out kernel, out user))
            {
                return -1.0;
            }
            double result = -1.0;
            if (_initialized)
            {
                long dIdle = idle - _lastIdle;
                long dTotal = (kernel + user) - (_lastKernel + _lastUser); // kernel에는 idle 포함
                if (dTotal > 0)
                {
                    double pct = (1.0 - ((double)dIdle / (double)dTotal)) * 100.0;
                    if (pct < 0.0) pct = 0.0;
                    if (pct > 100.0) pct = 100.0;
                    result = pct;
                }
            }
            _lastIdle = idle;
            _lastKernel = kernel;
            _lastUser = user;
            _initialized = true;
            return result;
        }
    }

    // 메모리 사용률: GlobalMemoryStatusEx
    internal sealed class RamMeter
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct MemoryStatusEx
        {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GlobalMemoryStatusEx(ref MemoryStatusEx lpBuffer);

        public double Percent = -1.0;
        public double TotalGb;
        public double UsedGb;

        public void Read()
        {
            try
            {
                MemoryStatusEx status = new MemoryStatusEx();
                status.dwLength = (uint)Marshal.SizeOf(typeof(MemoryStatusEx));
                if (!GlobalMemoryStatusEx(ref status))
                {
                    return;
                }
                double total = status.ullTotalPhys / 1073741824.0;
                double avail = status.ullAvailPhys / 1073741824.0;
                if (total <= 0.0)
                {
                    return;
                }
                Percent = (total - avail) / total * 100.0;
                TotalGb = total;
                UsedGb = total - avail;
            }
            catch (Exception ex)
            {
                Log.Write("RAM: " + ex.Message);
            }
        }
    }

    // 디스크 사용률: PDH 카운터 \PhysicalDisk(_Total)\% Disk Time
    internal sealed class DiskMeter
    {
        [StructLayout(LayoutKind.Explicit)]
        private struct CounterValue
        {
            // 실제 PDH_FMT_COUNTERVALUE: DWORD CStatus 후 8바이트 정렬 위치에 union
            [FieldOffset(0)]
            public uint CStatus;
            [FieldOffset(8)]
            public long LongValue;
            [FieldOffset(8)]
            public double DoubleValue;
        }

        [DllImport("pdh.dll", SetLastError = true)]
        private static extern int PdhOpenQuery(IntPtr szDataSource, UIntPtr dwUserData, ref IntPtr hQuery);

        [DllImport("pdh.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int PdhAddEnglishCounterW(IntPtr hQuery, string szFullCounterPath, UIntPtr dwUserData, ref IntPtr hCounter);

        [DllImport("pdh.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int PdhAddCounterW(IntPtr hQuery, string szFullCounterPath, UIntPtr dwUserData, ref IntPtr hCounter);

        [DllImport("pdh.dll", SetLastError = true)]
        private static extern int PdhCollectQueryData(IntPtr hQuery);

        [DllImport("pdh.dll", SetLastError = true)]
        private static extern int PdhGetFormattedCounterValue(IntPtr hCounter, int dwFormat, ref int lppdwType, out CounterValue lpValue);

        [DllImport("pdh.dll", SetLastError = true)]
        private static extern int PdhCloseQuery(IntPtr hQuery);

        private const int PdhFmtDouble = 0x00000200;

        private IntPtr _query = IntPtr.Zero;
        private IntPtr _counter = IntPtr.Zero;

        public DiskMeter()
        {
            try
            {
                IntPtr query = IntPtr.Zero;
                int rc = PdhOpenQuery(IntPtr.Zero, UIntPtr.Zero, ref query);
                if (rc != 0)
                {
                    Log.Write("PDH OpenQuery 실패: 0x" + rc.ToString("X"));
                    return;
                }
                IntPtr counter = IntPtr.Zero;
                rc = PdhAddEnglishCounterW(query, @"\PhysicalDisk(_Total)\% Disk Time", UIntPtr.Zero, ref counter);
                if (rc != 0)
                {
                    // 한국어 카운터 이름으로 재시도
                    rc = PdhAddCounterW(query, @"\물리적 디스크(_Total)\% 디스크 시간", UIntPtr.Zero, ref counter);
                }
                if (rc != 0)
                {
                    Log.Write("PDH 카운터 추가 실패: 0x" + rc.ToString("X"));
                    PdhCloseQuery(query);
                    return;
                }
                _query = query;
                _counter = counter;
                PdhCollectQueryData(query);
            }
            catch (Exception ex)
            {
                Log.Write("DISK 초기화: " + ex.Message);
            }
        }

        public double Read()
        {
            if (_query == IntPtr.Zero || _counter == IntPtr.Zero)
            {
                return -1.0;
            }
            try
            {
                PdhCollectQueryData(_query);
                CounterValue value = new CounterValue();
                int type = 0;
                int rc = PdhGetFormattedCounterValue(_counter, PdhFmtDouble, ref type, out value);
                if (rc != 0)
                {
                    return -1.0;
                }
                double pct = value.DoubleValue;
                if (pct < 0.0) pct = 0.0;
                if (pct > 100.0) pct = 100.0;
                return pct;
            }
            catch
            {
                return -1.0;
            }
        }
    }

    // GPU 사용률: nvidia-smi (백그라운드 스레드, 3초 주기)
    internal sealed class GpuMeter
    {
        public sealed class GpuInfo
        {
            public double Percent;
            public string Name;
        }

        private readonly Thread _thread;
        private volatile bool _running = true;
        private GpuInfo _info;

        public GpuMeter()
        {
            _thread = new Thread(RunLoop);
            _thread.IsBackground = true;
            _thread.Start();
        }

        public GpuInfo Info
        {
            get { return _info; }
        }

        public void Stop()
        {
            _running = false;
        }

        private void RunLoop()
        {
            while (_running)
            {
                try
                {
                    Query();
                }
                catch (Exception ex)
                {
                    Log.Write("GPU: " + ex.Message);
                    _info = null;
                }
                for (int i = 0; i < 30 && _running; i++)
                {
                    Thread.Sleep(100);
                }
            }
        }

        private void Query()
        {
            ProcessStartInfo info = new ProcessStartInfo();
            info.FileName = "nvidia-smi";
            info.Arguments = "--query-gpu=name,utilization.gpu --format=csv,noheader";
            info.UseShellExecute = false;
            info.CreateNoWindow = true;
            info.RedirectStandardOutput = true;
            info.RedirectStandardError = true;
            using (Process process = Process.Start(info))
            {
                string output = process.StandardOutput.ReadToEnd();
                if (!process.WaitForExit(8000))
                {
                    try { process.Kill(); }
                    catch { }
                    return;
                }
                double sum = 0.0;
                int count = 0;
                StringBuilder names = new StringBuilder();
                string[] lines = output.Split('\n');
                for (int i = 0; i < lines.Length; i++)
                {
                    string line = lines[i].Trim();
                    if (line.Length == 0) continue;
                    int comma = line.LastIndexOf(',');
                    if (comma < 0) continue;
                    string name = line.Substring(0, comma).Trim();
                    string utilText = line.Substring(comma + 1).Trim().Replace("%", "").Replace(" ", "");
                    double util;
                    if (!double.TryParse(utilText, NumberStyles.Any, CultureInfo.InvariantCulture, out util))
                    {
                        continue;
                    }
                    sum += util;
                    count++;
                    if (names.Length > 0) names.Append(", ");
                    names.Append(name);
                }
                if (count > 0)
                {
                    GpuInfo parsed = new GpuInfo();
                    parsed.Percent = sum / count;
                    parsed.Name = names.ToString();
                    _info = parsed;
                }
                else
                {
                    _info = null;
                }
            }
        }
    }

    // Wi-Fi 다운로드 속도: IP Helper GetIfTable의 802.11 어댑터 수신Octets 증분을
    // 2초 주기로 샘플링 (연결 상태/SSID는 netsh wlan show interfaces, 10초 주기)
    internal sealed class WifiMeter
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct MibIfRow2
        {
            public long InterfaceLuid;
            public int InterfaceIndex;
            public Guid InterfaceGuid;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string Alias;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string Description;
            public int PhysicalAddressLength;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)] public byte[] PhysicalAddress;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)] public byte[] PermanentPhysicalAddress;
            public int Mtu;
            public int Type;
            public int TunnelType;
            public int MediaType;
            public int PhysicalMediumType;
            public int AccessType;
            public int DirectionType;
            public uint InterfaceAndOperStatusFlags;
            public int OperStatus;
            public int AdminStatus;
            public int MediaConnectState;
            public Guid NetworkGuid;
            public int ConnectionType;
            public long TransmitLinkSpeed;
            public long ReceiveLinkSpeed;
            public long InOctets;
            public long InUcastPkts;
            public long InNUcastPkts;
            public long InDiscards;
            public long InErrors;
            public long InUnknownProtos;
            public long InUcastOctets;
            public long InMulticastOctets;
            public long InBroadcastOctets;
            public long OutOctets;
            public long OutUcastPkts;
            public long OutNUcastPkts;
            public long OutDiscards;
            public long OutErrors;
            public long OutUcastOctets;
            public long OutMulticastOctets;
            public long OutBroadcastOctets;
            public long OutQLen;
        }

        [DllImport("iphlpapi.dll")]
        private static extern int GetIfTable2(out IntPtr pIfTable);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr handle);

        public sealed class WifiInfo
        {
            public bool Connected;
            public double Signal = -1.0;
            public string Ssid = "";
            public int Rssi;
            public double RxMbps;
            public double TxMbps;
            public bool HasSpeed;
            public double DownMbps;
        }

        private readonly Thread _thread;
        private volatile bool _running = true;
        private WifiInfo _info;
        private readonly Dictionary<int, long> _lastInOctets = new Dictionary<int, long>();
        private int _lastSampleTick = -1;
        private int _tick;

        public WifiMeter()
        {
            _thread = new Thread(RunLoop);
            _thread.IsBackground = true;
            _thread.Start();
        }

        public WifiInfo Info
        {
            get { return _info; }
        }

        public void Stop()
        {
            _running = false;
        }

        private void RunLoop()
        {
            while (_running)
            {
                try
                {
                    SampleSpeeds();
                    if (_tick % 5 == 0)
                    {
                        QueryNetsh();
                    }
                    _tick++;
                }
                catch (Exception ex)
                {
                    Log.Write("WIFI: " + ex.Message);
                }
                for (int i = 0; i < 20 && _running; i++)
                {
                    Thread.Sleep(100);
                }
            }
        }

        // 802.11 어댑터(OperStatus=Up)의 수신Octets 증분 → 다운로드 bps
        private void SampleSpeeds()
        {
            IntPtr buf;
            int ret = GetIfTable2(out buf);
            if (ret != 0 || buf == IntPtr.Zero)
            {
                return;
            }
            try
            {
                int count = Marshal.ReadInt32(buf);
                if (count <= 0 || count > 1024)
                {
                    return;
                }
                int rowSize = Marshal.SizeOf(typeof(MibIfRow2));
                int now = Environment.TickCount;
                long elapsedMs = _lastSampleTick < 0 ? -1L : (long)unchecked((uint)(now - _lastSampleTick));
                _lastSampleTick = now;

                double bestBps = -1.0;
                Dictionary<int, long> next = new Dictionary<int, long>();
                for (int i = 0; i < count; i++)
                {
                    MibIfRow2 row = (MibIfRow2)Marshal.PtrToStructure(
                        new IntPtr(buf.ToInt64() + 8 + i * rowSize), typeof(MibIfRow2));
                    if (row.Type != 71 || row.OperStatus != 1)
                    {
                        continue;
                    }
                    long prevTmp;
                    if (elapsedMs > 0 && _lastInOctets.TryGetValue(row.InterfaceIndex, out prevTmp))
                    {
                        long delta = row.InOctets - prevTmp;
                        if (delta > 0)
                        {
                            double bps = delta * 8.0 / (elapsedMs / 1000.0);
                            if (bps > bestBps)
                            {
                                bestBps = bps;
                            }
                        }
                    }
                    next[row.InterfaceIndex] = row.InOctets;
                }
                _lastInOctets.Clear();
                foreach (KeyValuePair<int, long> kv in next)
                {
                    _lastInOctets[kv.Key] = kv.Value;
                }
                if (_info == null)
                {
                    _info = new WifiInfo();
                }
                _info.HasSpeed = bestBps >= 0.0;
                _info.DownMbps = bestBps < 0.0 ? 0.0 : bestBps / 1.0e6;
            }
            finally
            {
                LocalFree(buf);
            }
        }

        // Windows 11 빌드는 netsh 출력을 UTF-8로, 구형 빌드는 시스템 ANSI(cp949)로 출력함
        private static string DecodeNetshOutput(byte[] bytes)
        {
            string utf8 = Encoding.UTF8.GetString(bytes);
            if (Regex.IsMatch(utf8, @"(?m)^\s*(?:신호|Signal)\s*:\s*\d+\s*%"))
            {
                return utf8;
            }
            return Encoding.Default.GetString(bytes);
        }

        private void QueryNetsh()
        {
            ProcessStartInfo info = new ProcessStartInfo();
            info.FileName = "netsh";
            info.Arguments = "wlan show interfaces";
            info.UseShellExecute = false;
            info.CreateNoWindow = true;
            info.RedirectStandardOutput = true;
            info.RedirectStandardError = true;
            byte[] bytes;
            using (Process process = Process.Start(info))
            {
                using (MemoryStream ms = new MemoryStream())
                {
                    process.StandardOutput.BaseStream.CopyTo(ms);
                    if (!process.WaitForExit(8000))
                    {
                        try { process.Kill(); }
                        catch { }
                        return;
                    }
                    bytes = ms.ToArray();
                }
            }
            string output = DecodeNetshOutput(bytes);

            // netsh는 모든 무선 어댑터를 나열한다(연결 안 된 것이 먼저 올 수 있음):
            // 인터페이스 블록별로 파싱해서 "연결됨"인 블록의 값만 사용한다.
            List<KeyValuePair<string, Dictionary<string, string>>> blocks =
                new List<KeyValuePair<string, Dictionary<string, string>>>();
            Dictionary<string, string> current = null;
            foreach (string rawLine in output.Split('\n'))
            {
                string line = rawLine.TrimEnd('\r');
                Match name = Regex.Match(line, @"^\s*(?:이름|Name)\s*:\s*(.+?)\s*$");
                if (name.Success)
                {
                    current = new Dictionary<string, string>();
                    blocks.Add(new KeyValuePair<string, Dictionary<string, string>>(
                        name.Groups[1].Value, current));
                    continue;
                }
                if (current == null)
                {
                    continue;
                }
                Match field = Regex.Match(line, @"^\s*([^:]+?)\s*:\s*(.*?)\s*$");
                if (!field.Success)
                {
                    continue;
                }
                string key = FieldKey(Regex.Replace(field.Groups[1].Value, @"\s*\([^)]*\)\s*$", "").Trim());
                if (key != null && !current.ContainsKey(key))
                {
                    current[key] = field.Groups[2].Value;
                }
            }

            WifiInfo parsed = new WifiInfo();
            foreach (KeyValuePair<string, Dictionary<string, string>> block in blocks)
            {
                string state;
                if (!block.Value.TryGetValue("state", out state))
                {
                    continue;
                }
                if (state.IndexOf("연결됨") < 0 &&
                    !Regex.IsMatch(state, @"^\s*connected", RegexOptions.IgnoreCase))
                {
                    continue;
                }
                parsed.Connected = true;
                string v;
                if (block.Value.TryGetValue("ssid", out v))
                {
                    parsed.Ssid = v;
                }
                if (block.Value.TryGetValue("signal", out v))
                {
                    Match pm = Regex.Match(v, @"(\d+)");
                    if (pm.Success)
                    {
                        parsed.Signal = double.Parse(pm.Groups[1].Value, CultureInfo.InvariantCulture);
                    }
                }
                int rssi;
                if (block.Value.TryGetValue("rssi", out v) && int.TryParse(v, out rssi))
                {
                    parsed.Rssi = rssi;
                }
                double rate;
                if (block.Value.TryGetValue("rx", out v) &&
                    double.TryParse(v, NumberStyles.Any, CultureInfo.InvariantCulture, out rate))
                {
                    parsed.RxMbps = rate;
                }
                if (block.Value.TryGetValue("tx", out v) &&
                    double.TryParse(v, NumberStyles.Any, CultureInfo.InvariantCulture, out rate))
                {
                    parsed.TxMbps = rate;
                }
                break;   // 연결된 첫 블록만 사용
            }
            if (_info == null)
            {
                _info = new WifiInfo();
            }
            // 속도 필드만 이전 값에서 보존(신호/SSID/수신속도는 이번 파싱 값 사용)
            parsed.HasSpeed = _info.HasSpeed;
            parsed.DownMbps = _info.DownMbps;
            _info = parsed;
        }

        // netsh 필드 이름(한/영, 단위 괄호 제거 후) → 내부 키
        private static string FieldKey(string label)
        {
            if (label == "상태" || label == "State") return "state";
            if (label == "SSID") return "ssid";
            if (label == "신호" || label == "Signal") return "signal";
            if (label == "Rssi" || label == "RSSI") return "rssi";
            if (label.StartsWith("수신 속도") || label.StartsWith("Receive rate")) return "rx";
            if (label.StartsWith("전송 속도") || label.StartsWith("Transmit rate")) return "tx";
            return null;
        }
    }

    // 로컬 LLM(basalt + strata 서버) 토큰 사용량: 두 서버 /metrics의 누적 카운터
    // (프롬프트+출력 토큰) 증분을 5초 주기로 쌓아 월간 누적(tok)을 유지하고,
    // 월이 바뀌면 0에서 다시 시작한다.
    // 서버 재시작으로 카운터가 초기화되면 그 소스의 증분만 버리고 기준점 갱신(월 누수는 보존),
    // 서버가 다운되면 그 소스의 증분만 이번 폴링 건너뛴다.
    internal sealed class LlmMeter
    {
        private const string BasaltUrl = "http://127.0.0.1:8081/metrics";
        private static readonly string[] StrataUrls = new string[]
            { "http://127.0.0.1:8080/metrics", "http://127.0.0.1:18500/metrics" };
        private static readonly string LedgerPath =
            Path.Combine(Application.StartupPath, "llm-tok.json");

        private readonly Thread _thread;
        private volatile bool _running = true;
        private readonly object _gate = new object();
        private long _monthTokens;
        private long _basaltTokens;
        private long _strataTokens;
        private long _basaltPrompt = -1;
        private long _basaltOutput = -1;
        private long _strataPrompt = -1;
        private long _strataOutput = -1;
        private string _month = "";

        public LlmMeter()
        {
            LoadLedger();
            _thread = new Thread(RunLoop);
            _thread.IsBackground = true;
            _thread.Start();
        }

        public long MonthTokens
        {
            get { lock (_gate) { return _monthTokens; } }
        }

        public long BasaltTokens
        {
            get { lock (_gate) { return _basaltTokens; } }
        }

        public long StrataTokens
        {
            get { lock (_gate) { return _strataTokens; } }
        }

        public void Stop()
        {
            _running = false;
        }

        private void RunLoop()
        {
            while (_running)
            {
                try
                {
                    Poll();
                }
                catch (Exception ex)
                {
                    Log.Write("LLM: " + ex.Message);
                }
                for (int i = 0; i < 50 && _running; i++)
                {
                    Thread.Sleep(100);
                }
            }
        }

        private void Poll()
        {
            string basalt = Fetch(BasaltUrl);
            string strata = null;
            foreach (string url in StrataUrls)
            {
                strata = Fetch(url);
                if (strata != null)
                {
                    break;
                }
            }
            long bPrompt = basalt == null ? -1
                : MatchLong(basalt, "\"totals\":\\s*\\{.*?\"prompt\":\\s*(\\d+)");
            long bOutput = basalt == null ? -1
                : MatchLong(basalt, "\"decode_tokens\":\\s*(\\d+)");
            long sPrompt = strata == null ? -1
                : MatchLong(strata, "\"totals\":\\s*\\{[^}]*?\"prompt_tokens\":\\s*(\\d+)");
            long sOutput = strata == null ? -1
                : MatchLong(strata, "\"totals\":\\s*\\{[^}]*?\"output_tokens\":\\s*(\\d+)");
            if (bPrompt < 0 && sPrompt < 0)
            {
                return;   // 두 서버 모두 다운: 이번 폴링 스킵(누적은 유지)
            }
            lock (_gate)
            {
                string month = DateTime.Now.ToString("yyyy-MM");
                bool changed = false;
                if (_month != month)
                {
                    // 월 변경: 0부터 다시 시작
                    _month = month;
                    _monthTokens = 0;
                    _basaltTokens = 0;
                    _strataTokens = 0;
                    _basaltPrompt = -1;
                    _basaltOutput = -1;
                    _strataPrompt = -1;
                    _strataOutput = -1;
                    changed = true;
                }
                long bAdd = Delta(ref _basaltPrompt, ref _basaltOutput, bPrompt, bOutput);
                long sAdd = Delta(ref _strataPrompt, ref _strataOutput, sPrompt, sOutput);
                if (bAdd > 0)
                {
                    _monthTokens += bAdd;
                    _basaltTokens += bAdd;
                    changed = true;
                }
                if (sAdd > 0)
                {
                    _monthTokens += sAdd;
                    _strataTokens += sAdd;
                    changed = true;
                }
                if (changed)
                {
                    SaveLedger();
                }
            }
        }

        // 증분 = (프롬프트+출력) 델타. 카운터가 작아지면(서버/엔진 재시작으로 초기화) 증분 버리고
        // 기준점만 갱신; 소스 다운(카운터 < 0)이면 기준점을 건드리지 않고 0 반환
        private static long Delta(ref long lastPrompt, ref long lastOutput,
                                  long prompt, long output)
        {
            if (prompt < 0 || output < 0)
            {
                return 0;
            }
            long add = 0;
            if (lastPrompt >= 0 && prompt >= lastPrompt && output >= lastOutput)
            {
                add = (prompt - lastPrompt) + (output - lastOutput);
                if (add < 0)
                {
                    add = 0;
                }
            }
            lastPrompt = prompt;
            lastOutput = output;
            return add;
        }

        private static string Fetch(string url)
        {
            try
            {
                HttpWebRequest request = (HttpWebRequest)WebRequest.Create(url);
                request.Timeout = 3000;
                request.ReadWriteTimeout = 3000;
                request.Proxy = null;
                using (HttpWebResponse response = (HttpWebResponse)request.GetResponse())
                using (StreamReader reader = new StreamReader(
                           response.GetResponseStream(), Encoding.UTF8))
                {
                    return reader.ReadToEnd();
                }
            }
            catch
            {
                return null;
            }
        }

        private static long MatchLong(string text, string pattern)
        {
            Match m = Regex.Match(text, pattern, RegexOptions.Singleline);
            long value;
            if (m.Success && long.TryParse(m.Groups[1].Value, out value))
            {
                return value;
            }
            return -1;
        }

        // 월간 누적/기준점 보존: 월이 바뀌면 0부터, 서버 카운터 초기화는 증분 체크로 감지
        private void LoadLedger()
        {
            try
            {
                if (!File.Exists(LedgerPath))
                {
                    return;
                }
                string text = File.ReadAllText(LedgerPath);
                string month = MatchStr(text, "\"month\":\\s*\"([^\"]*)\"");
                long tokens = MatchLong(text, "\"tokens\":\\s*(\\d+)");
                if (month != DateTime.Now.ToString("yyyy-MM"))
                {
                    return;   // 지난 달 누적: 버리고 0부터
                }
                _month = month;
                _monthTokens = tokens;
                long bTok = MatchLong(text, "\"basaltTok\":\\s*(\\d+)");
                long sTok = MatchLong(text, "\"strataTok\":\\s*(\\d+)");
                if (bTok < 0 && sTok < 0)
                {
                    // 구 ledger(분리 전): 전체 합계를 basalt 것으로 간주
                    bTok = tokens;
                    sTok = 0;
                }
                _basaltTokens = bTok < 0 ? 0 : bTok;
                _strataTokens = sTok < 0 ? 0 : sTok;
                _basaltPrompt = MatchLong(text, "\"bP\":\\s*(-?\\d+)");
                _basaltOutput = MatchLong(text, "\"bO\":\\s*(-?\\d+)");
                _strataPrompt = MatchLong(text, "\"sP\":\\s*(-?\\d+)");
                _strataOutput = MatchLong(text, "\"sO\":\\s*(-?\\d+)");
                Log.Write("LLM 누적 로드: " + _month + " " + _monthTokens + "tok");
            }
            catch (Exception ex)
            {
                Log.Write("LLM 로드: " + ex.Message);
            }
        }

        private static string MatchStr(string text, string pattern)
        {
            Match m = Regex.Match(text, pattern, RegexOptions.Singleline);
            return m.Success ? m.Groups[1].Value : "";
        }

        private void SaveLedger()
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                sb.Append("{");
                sb.Append("\"month\":\"").Append(_month).Append("\",");
                sb.Append("\"tokens\":").Append(_monthTokens).Append(",");
                sb.Append("\"basaltTok\":").Append(_basaltTokens).Append(",");
                sb.Append("\"strataTok\":").Append(_strataTokens).Append(",");
                sb.Append("\"bP\":").Append(_basaltPrompt).Append(",");
                sb.Append("\"bO\":").Append(_basaltOutput).Append(",");
                sb.Append("\"sP\":").Append(_strataPrompt).Append(",");
                sb.Append("\"sO\":").Append(_strataOutput);
                sb.Append("}");
                File.WriteAllText(LedgerPath, sb.ToString());
            }
            catch
            {
            }
        }
    }

    // 작업표시줄 지표 오버레이: 마우스로 드래그해 이동 가능,
    // 작업표시줄 위에 놓으면 그쪽으로 흡수(배경 투명 + 글자 흰색→검정)되어 표시됨
    internal sealed class OverlayForm : Form
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct RECT
        {
            public int Left, Top, Right, Bottom;
        }

        [DllImport("user32.dll")]
        private static extern IntPtr FindWindow(string className, string windowName);

        [DllImport("user32.dll")]
        private static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);

        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern int GetClassName(IntPtr hWnd, System.Text.StringBuilder lpClassName, int nMaxCount);

        [DllImport("user32.dll")]
        private static extern bool SetWindowPos(IntPtr hWnd, IntPtr insertAfter,
            int x, int y, int cx, int cy, uint flags);

        // 픽셀 알파 기반 렌더링(UpdateLayeredWindow): 흡수 시 배경을 완전 투명하게
        [StructLayout(LayoutKind.Sequential)]
        private struct POINTL { public int X; public int Y; }

        [StructLayout(LayoutKind.Sequential)]
        private struct SIZEL { public int CX; public int CY; }

        [StructLayout(LayoutKind.Sequential)]
        private struct BLENDFUNCTION
        {
            public byte BlendOp;
            public byte BlendFlags;
            public byte SourceConstantAlpha;
            public byte AlphaFormat;
        }

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool UpdateLayeredWindow(IntPtr hWnd, IntPtr hdcDst,
            ref POINTL pptDst, ref SIZEL psize, IntPtr hdcSrc, ref POINTL pptSrc,
            uint crKey, ref BLENDFUNCTION pblend, uint dwFlags);

        [DllImport("user32.dll")]
        private static extern IntPtr GetDC(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern int ReleaseDC(IntPtr hWnd, IntPtr hdc);

        [DllImport("gdi32.dll")]
        private static extern IntPtr CreateCompatibleDC(IntPtr hdc);

        [DllImport("gdi32.dll")]
        private static extern IntPtr SelectObject(IntPtr hdc, IntPtr obj);

        [DllImport("gdi32.dll")]
        private static extern bool DeleteObject(IntPtr obj);

        [DllImport("gdi32.dll")]
        private static extern bool DeleteDC(IntPtr hdc);

        [StructLayout(LayoutKind.Sequential)]
        private struct BITMAPINFOHEADER
        {
            public int biSize;
            public int biWidth;
            public int biHeight;
            public short biPlanes;
            public short biBitCount;
            public int biCompression;
            public int biSizeImage;
            public int biXPelsPerMeter;
            public int biYPelsPerMeter;
            public int biClrUsed;
            public int biClrImportant;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BITMAPINFO
        {
            public BITMAPINFOHEADER bmiHeader;
            public int bmiColors;   // 1비트 팔레트 자리(32bit에서는 미사용)
        }

        [DllImport("gdi32.dll")]
        private static extern IntPtr CreateDIBSection(IntPtr hdc, ref BITMAPINFO bmi,
            uint usage, out IntPtr ppvBits, IntPtr hSection, uint offset);

        [DllImport("kernel32.dll")]
        private static extern void RtlMoveMemory(IntPtr dest, IntPtr src, IntPtr count);

        private readonly Font _font;
        private string[] _parts = new string[0];
        private int[] _values = new int[0];
        private bool _absorbed;      // 작업표시줄에 흡수 상태
        private bool _manual;        // 사용자가 드래그로 놓음 → 자동 재배치 안 함
        private bool _dragging;
        private Point _dragMouse;
        private Point _dragLocation;
        private IntPtr _trayHwnd = IntPtr.Zero;
        private int _absorbX = -1;    // 흡수 시 가로 위치(놓은 지점)
        private int _trayMissingTicks; // 작업표시줄 사라짐 감지 틱 수(임시 상황 보호)

        public OverlayForm()
        {
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            TopMost = true;
            StartPosition = FormStartPosition.Manual;
            BackColor = Color.FromArgb(24, 24, 27);
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint
                     | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            _font = new Font("Segoe UI", 9.75f, FontStyle.Bold);
            Microsoft.Win32.SystemEvents.DisplaySettingsChanged += OnDisplaySettingsChanged;
            LoadState();
            SetText(new string[] { "수집 중..." }, new int[] { -1 });
            UpdatePlacement();
        }

        // 위치/흡수 상태 저장: 상태 변화·종료 시 placement.ini에 기록,
        // 시작 시 다시 읽어 마지막 위치를 기본 위치로 복원
        private static string SettingsPath
        {
            get { return Path.Combine(Application.StartupPath, "placement.ini"); }
        }

        public void SaveState()
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                sb.Append("absorbed=").Append(_absorbed ? "1" : "0").Append(Environment.NewLine);
                sb.Append("manual=").Append(_manual ? "1" : "0").Append(Environment.NewLine);
                sb.Append("left=").Append(Left).Append(Environment.NewLine);
                sb.Append("top=").Append(Top).Append(Environment.NewLine);
                sb.Append("absorbX=").Append(_absorbX).Append(Environment.NewLine);
                sb.Append("tray=").Append(TrayClassName(_trayHwnd)).Append(Environment.NewLine);
                File.WriteAllText(SettingsPath, sb.ToString());
            }
            catch
            {
            }
        }

        private static string TrayClassName(IntPtr hwnd)
        {
            if (hwnd == IntPtr.Zero)
            {
                return "";
            }
            System.Text.StringBuilder sb = new System.Text.StringBuilder(64);
            GetClassName(hwnd, sb, sb.Capacity);
            return sb.ToString();
        }

        // 저장된 작업표시줄 창 핸들을 클래스 이름(또는 기본 후보)로 다시 찾기
        private static IntPtr FindTray(string preferred)
        {
            string[] classes = new string[] { "Shell_SecondaryTrayWnd", "Shell_TrayWnd" };
            for (int i = 0; i < classes.Length; i++)
            {
                if (classes[i] != preferred)
                {
                    continue;
                }
                IntPtr h = FindWindow(classes[i], null);
                if (h != IntPtr.Zero && IsWindowVisible(h))
                {
                    return h;
                }
            }
            foreach (string cls in classes)
            {
                IntPtr h = FindWindow(cls, null);
                if (h != IntPtr.Zero && IsWindowVisible(h))
                {
                    return h;
                }
            }
            return IntPtr.Zero;
        }

        private void LoadState()
        {
            try
            {
                if (!File.Exists(SettingsPath))
                {
                    return;
                }
                Dictionary<string, string> map = new Dictionary<string, string>();
                foreach (string line in File.ReadAllLines(SettingsPath))
                {
                    int eq = line.IndexOf('=');
                    if (eq > 0)
                    {
                        map[line.Substring(0, eq).Trim()] = line.Substring(eq + 1).Trim();
                    }
                }
                string v;
                int num;
                if (map.TryGetValue("left", out v) && int.TryParse(v, out num)) { Left = num; }
                if (map.TryGetValue("top", out v) && int.TryParse(v, out num)) { Top = num; }
                bool absorbed;
                if (map.TryGetValue("absorbed", out v) && ParseBool(v, out absorbed) && absorbed)
                {
                    if (map.TryGetValue("absorbX", out v) && int.TryParse(v, out num))
                    {
                        _absorbX = num;
                    }
                    string trayName = "";
                    map.TryGetValue("tray", out trayName);
                    IntPtr tray = FindTray(trayName);
                    _trayHwnd = tray;
                    _absorbed = true;
                    if (tray != IntPtr.Zero)
                    {
                        Log.Write("위치 복원: 작업표시줄 흡수 x=" + _absorbX);
                    }
                    else
                    {
                        // 부팅 시점엔 작업표시줄이 아직 없을 수 있음 → 매 틱 재시도(대기)
                        Log.Write("위치 복원: 작업표시줄 대기 중(흡수 예정) x=" + _absorbX);
                    }
                    return;
                }
                // 흡수 복원 실패(작업표시줄 없음 등) → 저장된 left/top을 수동 위치로 유지
                bool manual;
                if (map.TryGetValue("manual", out v) && ParseBool(v, out manual))
                {
                    _manual = manual;
                }
                else
                {
                    _manual = true;
                }
                Log.Write("위치 복원: 수동 x=" + Left + " y=" + Top + " manual=" + _manual);
            }
            catch (Exception ex)
            {
                Log.Write("위치 로드 실패: " + ex.Message);
            }
        }

        // "1"/"0" 및 "true"/"false" 모두 허용
        private static bool ParseBool(string text, out bool value)
        {
            if (text == "1")
            {
                value = true;
                return true;
            }
            if (text == "0")
            {
                value = false;
                return true;
            }
            return bool.TryParse(text, out value);
        }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= 0x00000080   // WS_EX_TOOLWINDOW : alt-tab/작업표시줄 제외
                            | 0x08000000   // WS_EX_NOACTIVATE : 포커스 빼앗지 않음
                            | 0x00080000;  // WS_EX_LAYERED : UpdateLayeredWindow 필수
                return cp;
            }
        }

        // 90% 이상 빨강, 50% 이상 파랑, 나머지: 기본색(흡수 전 흰색 / 흡수 후 검정)
        private Color ColorFor(int value)
        {
            if (value >= 90)
            {
                return Color.FromArgb(255, 82, 82);
            }
            if (value >= 50)
            {
                return Color.FromArgb(96, 165, 250);
            }
            return _absorbed ? Color.Black : Color.White;
        }

        public void SetText(string[] parts, int[] values)
        {
            bool same = parts.Length == _parts.Length && values.Length == _values.Length;
            if (same)
            {
                for (int i = 0; i < parts.Length; i++)
                {
                    if (parts[i] != _parts[i] || values[i] != _values[i])
                    {
                        same = false;
                        break;
                    }
                }
            }
            if (same)
            {
                return;
            }
            _parts = parts;
            _values = values;
            int width = 16;
            foreach (string part in parts)
            {
                width += TextRenderer.MeasureText(part, _font, Size.Empty, TextFormatFlags.NoPadding).Width + 10;
            }
            Width = width;
            Height = _font.Height + 10;
            UpdatePlacement();
            RenderLayered();
        }

        // 픽셀 알파 렌더링: 배경(흡수 시 완전 투명 / 일반 시 반투명 어두운색) + 텍스트를
        // 32bit 비트맵에 그리고 UpdateLayeredWindow로 창 내용으로 교체
        // → 흡수 시 작업표시줄이 그대로 비침(배경 제거), 텍스트만 보임
        private void RenderLayered()
        {
            try
            {
                if (!IsHandleCreated || IsDisposed || Width <= 0 || Height <= 0)
                {
                    return;
                }
                //Format32bppPArgb: 프리멀티플라이프 알파 → UpdateLayeredWindow(AC_SRC_ALPHA)
                //요구사항 충족. GetHbitmap은 알파가 유실되므로 DIB 섹션으로 직접 복사
                using (Bitmap bmp = new Bitmap(Width, Height,
                           System.Drawing.Imaging.PixelFormat.Format32bppPArgb))
                {
                    using (Graphics g = Graphics.FromImage(bmp))
                    {
                        //그레이스케일 AA: 투명 배경 위에서도 색 번짐(fringe) 없이 안티앨리어싱
                        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
                        if (!_absorbed)
                        {
                            using (SolidBrush bg = new SolidBrush(Color.FromArgb(235, 24, 24, 27)))
                            {
                                g.FillRectangle(bg, 0, 0, Width, Height);
                            }
                        }
                        StringFormat fmt = new StringFormat();
                        fmt.FormatFlags = StringFormatFlags.NoWrap;
                        int y = (Height - _font.Height) / 2;
                        int x = 8;
                        for (int i = 0; i < _parts.Length; i++)
                        {
                            int value = i < _values.Length ? _values[i] : -1;
                            using (SolidBrush brush = new SolidBrush(ColorFor(value)))
                            {
                                g.DrawString(_parts[i], _font, brush, x, y, fmt);
                            }
                            x += TextRenderer.MeasureText(_parts[i], _font, Size.Empty, TextFormatFlags.NoPadding).Width + 10;
                        }
                    }
                    IntPtr screen = GetDC(IntPtr.Zero);
                    IntPtr mem = CreateCompatibleDC(screen);
                    BITMAPINFO bi = new BITMAPINFO();
                    bi.bmiHeader.biSize = System.Runtime.InteropServices.Marshal.SizeOf(typeof(BITMAPINFOHEADER));
                    bi.bmiHeader.biWidth = Width;
                    bi.bmiHeader.biHeight = -Height;   // top-down
                    bi.bmiHeader.biPlanes = 1;
                    bi.bmiHeader.biBitCount = 32;
                    IntPtr bits;
                    IntPtr dib = CreateDIBSection(mem, ref bi, 0, out bits, IntPtr.Zero, 0);
                    if (dib == IntPtr.Zero || bits == IntPtr.Zero)
                    {
                        Log.Write("CreateDIBSection 실패 dib=" + dib + " bits=" + bits);
                        DeleteDC(mem);
                        ReleaseDC(IntPtr.Zero, screen);
                        return;
                    }
                    IntPtr old = SelectObject(mem, dib);
                    System.Drawing.Imaging.BitmapData bd = bmp.LockBits(
                        new Rectangle(0, 0, Width, Height),
                        System.Drawing.Imaging.ImageLockMode.ReadOnly,
                        System.Drawing.Imaging.PixelFormat.Format32bppPArgb);
                    RtlMoveMemory(bits, bd.Scan0, new IntPtr(Width * Height * 4));
                    bmp.UnlockBits(bd);
                    POINTL dst = new POINTL();
                    dst.X = Left;
                    dst.Y = Top;
                    SIZEL size = new SIZEL();
                    size.CX = Width;
                    size.CY = Height;
                    POINTL src = new POINTL();
                    BLENDFUNCTION blend = new BLENDFUNCTION();
                    blend.BlendOp = 0;              // AC_SRC_OVER
                    blend.BlendFlags = 0;
                    blend.SourceConstantAlpha = 255;
                    blend.AlphaFormat = 1;          // AC_SRC_ALPHA
                    bool ok = UpdateLayeredWindow(Handle, screen, ref dst, ref size,
                        mem, ref src, 0, ref blend, 0x00000002 /* ULW_ALPHA */);
                    if (!ok)
                    {
                        Log.Write("UpdateLayeredWindow 실패 err=" +
                            System.Runtime.InteropServices.Marshal.GetLastWin32Error());
                    }
                    SelectObject(mem, old);
                    DeleteObject(dib);
                    DeleteDC(mem);
                    ReleaseDC(IntPtr.Zero, screen);
                }
            }
            catch
            {
            }
        }

        // 레이어드 창은 기본값을 투명 픽셀이 클릭 통과 → 흡수(배경 투명) 상태에서도
        // 창 전체 사각형으로 드래그되도록 hit-test를 항상 클라이언트 영역으로 고정
        protected override void WndProc(ref Message m)
        {
            const int WM_NCHITTEST = 0x0081;
            if (m.Msg == WM_NCHITTEST)
            {
                m.Result = (IntPtr)1;   // HTCLIENT
                return;
            }
            base.WndProc(ref m);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            int y = (Height - _font.Height) / 2;
            int x = 8;
            for (int i = 0; i < _parts.Length; i++)
            {
                int value = i < _values.Length ? _values[i] : -1;
                Point pt = new Point(x, y);
                TextRenderer.DrawText(e.Graphics, _parts[i], _font, pt, ColorFor(value), TextFormatFlags.NoPadding);
                x += TextRenderer.MeasureText(_parts[i], _font, Size.Empty, TextFormatFlags.NoPadding).Width + 10;
            }
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button == MouseButtons.Left)
            {
                _dragging = true;
                _dragMouse = Control.MousePosition;
                _dragLocation = Location;
                Capture = true;
            }
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (_dragging)
            {
                Point m = Control.MousePosition;
                Point p = new Point(_dragLocation.X + m.X - _dragMouse.X,
                                    _dragLocation.Y + m.Y - _dragMouse.Y);
                Location = ApplyMagnets(p, m);
            }
        }

        // 드래그 중 자석 스냅: 작업표시줄 테두리나 모니터 상단 테두리에
        // 임계값(32px) 이내로 접근하면 테두리에 딱 달라붙도록 위치를 보정한다.
        // 작업표시줄 위(영역 겹침)로는 자유 이동 → 그곳에 놓으면 흡수됨
        private Point ApplyMagnets(Point p, Point cursor)
        {
            const int SNAP = 32;
            Rectangle r = new Rectangle(p, Size);

            // 작업표시줄 테두리 자석
            string[] classes = new string[] { "Shell_SecondaryTrayWnd", "Shell_TrayWnd" };
            foreach (string cls in classes)
            {
                IntPtr h = FindWindow(cls, null);
                if (h == IntPtr.Zero || !IsWindowVisible(h))
                {
                    continue;
                }
                RECT tr0;
                if (!GetWindowRect(h, out tr0))
                {
                    continue;
                }
                Rectangle tr = Rectangle.FromLTRB(tr0.Left, tr0.Top, tr0.Right, tr0.Bottom);
                if (r.IntersectsWith(tr))
                {
                    continue;   // 작업표시줄 영역 위: 흡수 후보, 자유 이동
                }
                Rectangle ex = Rectangle.Inflate(tr, SNAP, SNAP);
                if (!ex.IntersectsWith(r))
                {
                    continue;
                }
                if (r.Bottom <= tr.Top + SNAP && r.Bottom >= tr.Top - SNAP)
                {
                    p.Y = tr.Top - Height;      // 작업표시줄 윗 테두리에 착석
                }
                else if (r.Top >= tr.Bottom - SNAP && r.Top <= tr.Bottom + SNAP)
                {
                    p.Y = tr.Bottom;            // 작업표시줄 아랫 테두리(상단 작업표시줄 경우)
                }
                r = new Rectangle(p, Size);
            }

            // 모니터 상단 테두리 자석
            Screen s = Screen.FromPoint(cursor);
            Rectangle sb = s.Bounds;
            if (r.Top <= sb.Top + SNAP && r.Top >= sb.Top - SNAP)
            {
                p.Y = sb.Top;
            }
            // 모니터 하단 테두리 자석: 하단(작업표시줄이 없으면 WorkingArea 바닥 = 모니터 바닥)
            // 근처에 가면 바닥에 딱 달라붙음
            Rectangle wa = s.WorkingArea;
            if (r.Bottom >= wa.Bottom - SNAP && r.Bottom <= wa.Bottom + SNAP)
            {
                p.Y = wa.Bottom - Height;
            }
            return p;
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (e.Button == MouseButtons.Left && _dragging)
            {
                _dragging = false;
                Capture = false;
                TryAbsorb();
            }
        }

        // 드롭 지점이 작업표시줄과 겹치면 그 작업표시줄에 흡수, 아니면 현재 위치 유지
        private void TryAbsorb()
        {
            Rectangle me = new Rectangle(Location, Size);
            string[] classes = new string[] { "Shell_SecondaryTrayWnd", "Shell_TrayWnd" };
            foreach (string cls in classes)
            {
                IntPtr h = FindWindow(cls, null);
                if (h == IntPtr.Zero || !IsWindowVisible(h))
                {
                    continue;
                }
                RECT r;
                if (!GetWindowRect(h, out r))
                {
                    continue;
                }
                Rectangle tray = Rectangle.FromLTRB(r.Left, r.Top, r.Right, r.Bottom);
                if (me.IntersectsWith(tray))
                {
                    _trayHwnd = h;
                    _absorbX = me.Left;   // 가로 방향은 놓은 위치 유지
                    SetAbsorbed(true);
                    _manual = false;
                    SnapToTray(tray);
                    SaveState();
                    return;
                }
            }
            if (_absorbed)
            {
                SetAbsorbed(false);
            }
            _manual = true;
            SaveState();
        }

        // 흡수 위치: 가로 = 놓은 지점(작표시줄 범위 내로 클램프), 세로 = 작업표시줄 중앙
        private void SnapToTray(Rectangle tray)
        {
            int x = _absorbX;
            if (x < tray.Left + 2)
            {
                x = tray.Left + 2;
            }
            if (x > tray.Right - Width - 2)
            {
                x = tray.Right - Width - 2;
            }
            _absorbX = x;
            Left = x;
            Top = tray.Top + (tray.Height - Height) / 2;
            RaiseTopmost();
        }

        // 다른 최상위 창(UWP 등)에 가려져 드래그가 막히는 것을 방지: 매번 맨 앞으로 다시 올림
        private void RaiseTopmost()
        {
            try
            {
                if (IsHandleCreated && !IsDisposed)
                {
                    // HWND_TOPMOST(-1), SWP_NOMOVE|SWP_NOSIZE|SWP_NOACTIVATE
                    SetWindowPos(Handle, new IntPtr(-1), 0, 0, 0, 0, 0x0013);
                }
            }
            catch
            {
            }
        }

        // 흡수 전환: 배경 유무만 다르므로 렌더링만 다시 수행
        private void SetAbsorbed(bool absorbed)
        {
            _absorbed = absorbed;
            RenderLayered();
        }

        // 매 초 호출: 드래그 중에는 건너뜀, 흡수 상태면 작업표시줄 위치를 계속 추적,
        // 수동 배치했으면 위치 유지, 기본(자동)이면 재배치
        public void UpdatePlacement()
        {
            if (_dragging)
            {
                return;
            }
            if (_absorbed)
            {
                if (_trayHwnd == IntPtr.Zero || !IsWindowVisible(_trayHwnd))
                {
                    // explorer 재시작/절전/종료 과정 등의 임시 상황:
                    // 작업표시줄이 일정 시간(15초) 이상 계속 없을 때만 흡수 해제
                    IntPtr tray = FindTray(TrayClassName(_trayHwnd));
                    if (tray == IntPtr.Zero)
                    {
                        _trayMissingTicks++;
                        if (_trayMissingTicks < 15)
                        {
                            return;
                        }
                        SetAbsorbed(false);
                        _manual = true;
                        SaveState();
                        return;
                    }
                    _trayHwnd = tray;
                }
                _trayMissingTicks = 0;
                RECT r;
                if (GetWindowRect(_trayHwnd, out r))
                {
                    SnapToTray(Rectangle.FromLTRB(r.Left, r.Top, r.Right, r.Bottom));
                }
                return;
            }
            if (!_manual)
            {
                Reposition();
            }
            else
            {
                // 수동 배치: 작업표시줄 등에 z-order로 가려지지 않도록 매 틱 맨 앞으로
                RaiseTopmost();
            }
        }

        public void Reposition()
        {
            // 보조 모니터가 있으면 항상 보조 모니터에 배치:
            // 작업표시줄이 있으면 그 바로 위(WorkingArea가 제외 영역 반영),
            // 사라지면(자동숨김 등) WorkingArea == 모니터 전체 → 최하단 배치
            Screen target = null;
            foreach (Screen s in Screen.AllScreens)
            {
                if (!s.Primary)
                {
                    target = s;
                    break;
                }
            }
            if (target == null)
            {
                target = Screen.PrimaryScreen;
            }
            Rectangle wa = target.WorkingArea;
            Left = wa.Right - Width - 6;
            Top = wa.Bottom - Height - 2;
            RaiseTopmost();
        }

        private void OnDisplaySettingsChanged(object sender, EventArgs e)
        {
            try
            {
                if (IsHandleCreated && !IsDisposed)
                {
                    BeginInvoke(new MethodInvoker(UpdatePlacement));
                }
            }
            catch
            {
            }
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            SaveState();
            base.OnFormClosed(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                Microsoft.Win32.SystemEvents.DisplaySettingsChanged -= OnDisplaySettingsChanged;
                _font.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    internal sealed class TrayContext : ApplicationContext
    {
        [DllImport("user32.dll")]
        private static extern bool DestroyIcon(IntPtr handle);

        private readonly NotifyIcon _tray;
        private readonly System.Windows.Forms.Timer _timer;
        private readonly OverlayForm _overlay;
        private readonly CpuMeter _cpu = new CpuMeter();
        private readonly RamMeter _ram = new RamMeter();
        private readonly DiskMeter _disk = new DiskMeter();
        private readonly GpuMeter _gpu = new GpuMeter();
        private readonly WifiMeter _wifi = new WifiMeter();
        private readonly LlmMeter _llm = new LlmMeter();

        private readonly ToolStripMenuItem _menuCpu;
        private readonly ToolStripMenuItem _menuRam;
        private readonly ToolStripMenuItem _menuDisk;
        private readonly ToolStripMenuItem _menuGpu;
        private readonly ToolStripMenuItem _menuWifi;
        private readonly ToolStripMenuItem _menuLlm;
        private int _tickCount;

        public TrayContext()
        {
            ContextMenuStrip menu = new ContextMenuStrip();
            menu.ShowImageMargin = false;
            _menuCpu = new ToolStripMenuItem("CPU: -");
            _menuRam = new ToolStripMenuItem("메모리: -");
            _menuGpu = new ToolStripMenuItem("GPU: -");
            _menuDisk = new ToolStripMenuItem("디스크: -");
            _menuWifi = new ToolStripMenuItem("Wi-Fi: -");
            _menuLlm = new ToolStripMenuItem("LLM: -");
            ToolStripMenuItem exitItem = new ToolStripMenuItem("종료");
            exitItem.Click += delegate
            {
                _overlay.Close();
            };
            menu.Items.Add(_menuCpu);
            menu.Items.Add(_menuRam);
            menu.Items.Add(_menuGpu);
            menu.Items.Add(_menuDisk);
            menu.Items.Add(_menuWifi);
            menu.Items.Add(_menuLlm);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(exitItem);

            _tray = new NotifyIcon();
            _tray.Icon = BuildIcon();
            _tray.ContextMenuStrip = menu;
            _tray.Text = "시스템 모니터링 시작 중...";

            _overlay = new OverlayForm();
            // 오버레이 창이 닫히면(종료 메뉴/WM_CLOSE 등) 앱 전체 종료
            _overlay.FormClosed += delegate
            {
                _tray.Visible = false;
                _gpu.Stop();
                _wifi.Stop();
                _llm.Stop();
                _timer.Stop();
                Log.Write("종료");
                ExitThread();
            };
            _overlay.Show();

            _timer = new System.Windows.Forms.Timer();
            _timer.Interval = 1000;
            _timer.Tick += OnTick;
            _timer.Start();
            Log.Write("시작");
        }

        private void OnTick(object sender, EventArgs e)
        {
            try
            {
                double cpu = _cpu.Read();
                _ram.Read();
                double disk = _disk.Read();
                GpuMeter.GpuInfo gpu = _gpu.Info;
                WifiMeter.WifiInfo wifi = _wifi.Info;

                string cpuText = Pct(cpu);
                string ramText = Pct(_ram.Percent);
                string gpuText = GpuPct(gpu);
                string diskText = Pct(disk);
                string wifiText = WifiSpeed(wifi);
                string llmText = TokText(_llm.MonthTokens);

                string summary = "CPU " + cpuText + " RAM " + ramText + " GPU " + gpuText
                    + " 디스크 " + diskText + " Wi-Fi " + wifiText + " LLM " + llmText;
                _tray.Text = summary;
                // Wi-Fi는 신호 세기(높을수록 좋음)라서 사용률 색상 규칙에서 제외 → 항상 흰색
                // LLM은 월간 토큰량이 100M↑ 파랑 / 1G↑ 빨강 (아래는 기본색)
                _overlay.SetText(
                    new string[] { "CPU " + cpuText, "RAM " + ramText, "GPU " + gpuText,
                                   "디스크 " + diskText, "Wi-Fi " + wifiText,
                                   "LLM " + llmText },
                    new int[] { Rounded(cpu), Rounded(_ram.Percent),
                                gpu == null ? -1 : Rounded(gpu.Percent),
                                Rounded(disk), -1, LlmColorTier(_llm.MonthTokens) });
                // 작업표시줄 표시/자동숨김/흡수 상태 변화 감지용 매 초 위치 재계산
                _overlay.UpdatePlacement();

                _menuCpu.Text = "CPU 사용량: " + Pct(cpu);
                _menuRam.Text = string.Format("메모리: {0} ({1:0.0} / {2:0.0} GB)",
                    Pct(_ram.Percent), _ram.UsedGb, _ram.TotalGb);
                _menuDisk.Text = "디스크 사용량: " + Pct(disk);

                if (gpu != null && gpu.Percent >= 0.0)
                {
                    _menuGpu.Text = string.Format("GPU: {0}% - {1}", (int)Math.Round(gpu.Percent), gpu.Name);
                }
                else
                {
                    _menuGpu.Text = "GPU: 정보 없음 (NVIDIA 드라이버 확인)";
                }

                _menuWifi.Text = BuildWifiText(wifi);
                _menuLlm.Text = "LLM 이번 달: "
                    + _llm.MonthTokens.ToString("#,0", CultureInfo.InvariantCulture) + " tok (basalt "
                    + _llm.BasaltTokens.ToString("#,0", CultureInfo.InvariantCulture) + " / strata "
                    + _llm.StrataTokens.ToString("#,0", CultureInfo.InvariantCulture) + ")";

                _tickCount++;
                if (_tickCount % 15 == 1 || _tickCount == 6)
                {
                    Log.Write("샘플: " + _tray.Text);
                }
            }
            catch (Exception ex)
            {
                Log.Write("TICK: " + ex);
            }
        }

        private static string BuildWifiText(WifiMeter.WifiInfo wifi)
        {
            StringBuilder sb = new StringBuilder("Wi-Fi: ");
            if (wifi == null)
            {
                sb.Append("확인 중...");
            }
            else if (!wifi.Connected)
            {
                sb.Append("연결 없음");
            }
            else if (wifi.HasSpeed)
            {
                double mbps = wifi.DownMbps;
                if (mbps >= 1.0)
                {
                    sb.Append("다운 ").Append(mbps.ToString("0.0", CultureInfo.InvariantCulture)).Append(" Mbps");
                }
                else
                {
                    sb.Append("다운 ").Append(((int)Math.Round(mbps * 1000.0)).ToString(CultureInfo.InvariantCulture)).Append(" Kbps");
                }
                if (!string.IsNullOrEmpty(wifi.Ssid))
                {
                    sb.Append(" - ").Append(wifi.Ssid);
                }
            }
            else
            {
                sb.Append("연결됨");
            }
            return sb.ToString();
        }

        private static int Rounded(double value)
        {
            if (value < 0.0)
            {
                return -1;
            }
            return (int)Math.Round(value);
        }

        private static string Pct(double value)
        {
            if (value < 0.0)
            {
                return "--";
            }
            return ((int)Math.Round(value)).ToString(CultureInfo.InvariantCulture) + "%";
        }

        private static string GpuPct(GpuMeter.GpuInfo gpu)
        {
            if (gpu == null || gpu.Percent < 0.0)
            {
                return "--";
            }
            return ((int)Math.Round(gpu.Percent)).ToString(CultureInfo.InvariantCulture) + "%";
        }

        private static string WifiSpeed(WifiMeter.WifiInfo wifi)
        {
            if (wifi == null || !wifi.Connected || !wifi.HasSpeed)
            {
                return "--";
            }
            double mbps = wifi.DownMbps;
            if (mbps >= 1.0)
            {
                return mbps.ToString("0.0", CultureInfo.InvariantCulture) + "Mbps";
            }
            return ((int)Math.Round(mbps * 1000.0)).ToString(CultureInfo.InvariantCulture) + "Kbps";
        }

        // 토큰 수 표시: 단위와 tok 사이에 한 칸 띄어쓰기 — "1.2G tok", "2.1M tok", "950K tok", "950 tok"
        private static string TokText(long n)
        {
            if (n >= 1000000000)
            {
                return (n / 1000000000.0).ToString("0.0", CultureInfo.InvariantCulture) + "G tok";
            }
            if (n >= 1000000)
            {
                return (n / 1000000.0).ToString("0.0", CultureInfo.InvariantCulture) + "M tok";
            }
            if (n >= 1000)
            {
                return (n / 1000.0).ToString("0.0", CultureInfo.InvariantCulture) + "K tok";
            }
            return n.ToString(CultureInfo.InvariantCulture) + " tok";
        }

        // LLM 월간 토큰 색상 등급: ColorFor 규칙(>=90 빨강, >=50 파랑)에 맞는 값으로 변환
        // 1G tok↑ → 빨강, 100M tok↑ → 파랑, 그 외 → 기본색(-1)
        private static int LlmColorTier(long tokens)
        {
            if (tokens >= 1000000000)
            {
                return 90;
            }
            if (tokens >= 100000000)
            {
                return 60;
            }
            return -1;
        }

        private static Icon BuildIcon()
        {
            using (Bitmap bitmap = new Bitmap(32, 32))
            {
                using (Graphics g = Graphics.FromImage(bitmap))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    g.Clear(Color.Transparent);
                    using (SolidBrush dark = new SolidBrush(Color.FromArgb(255, 70, 70, 70)))
                    using (SolidBrush green = new SolidBrush(Color.FromArgb(255, 39, 174, 96)))
                    using (SolidBrush blue = new SolidBrush(Color.FromArgb(255, 41, 128, 185)))
                    using (SolidBrush orange = new SolidBrush(Color.FromArgb(255, 230, 126, 34)))
                    {
                        g.FillRectangle(dark, 4, 27, 24, 2);
                        g.FillRectangle(green, 6, 17, 5, 10);
                        g.FillRectangle(blue, 13, 11, 5, 16);
                        g.FillRectangle(orange, 20, 5, 5, 22);
                    }
                }
                IntPtr hIcon = bitmap.GetHicon();
                try
                {
                    using (Icon temp = Icon.FromHandle(hIcon))
                    {
                        return (Icon)temp.Clone();
                    }
                }
                finally
                {
                    DestroyIcon(hIcon);
                }
            }
        }
    }
}
