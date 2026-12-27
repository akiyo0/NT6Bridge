using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

[assembly: System.Reflection.AssemblyVersion("0.2.0.0")]
[assembly: System.Reflection.AssemblyTitle("NT6Bridge Server")]
[assembly: System.Reflection.AssemblyProduct("NT6Bridge Server")]

namespace NT6BridgeConsole
{
    internal static class Program
    {
        private static string stateDir;
        private static string pipeName = "NT6BridgeConsole";
        // Screenshots pass through as one JSON line, so the 2 MB default limit is too small.
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
        private static Form1 form;
        internal static string McpCommand;

        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [STAThread]
        private static void Main(string[] args)
        {
            bool headless = false;
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--state-dir" && i + 1 < args.Length) stateDir = args[++i];
                else if (args[i] == "--pipe" && i + 1 < args.Length) pipeName = args[++i];
                else if (args[i] == "--mcp" && i + 1 < args.Length) McpCommand = args[++i];
                else if (args[i] == "--headless") headless = true;
            }
            if (string.IsNullOrEmpty(stateDir))
            {
                stateDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NT6BridgeConsole");
            }
            Directory.CreateDirectory(stateDir);

            var pipeThread = new Thread(PipeServerLoop) { IsBackground = true };
            pipeThread.Start();

            if (headless)
            {
                Console.WriteLine("NT6Bridge Server (headless)");
                Console.WriteLine("state: " + stateDir);
                Console.WriteLine("pipe:  \\\\.\\pipe\\" + pipeName);
                Console.WriteLine("Press Ctrl+C to stop.");
                var quit = new ManualResetEvent(false);
                Console.CancelKeyPress += (s, e) => { e.Cancel = true; quit.Set(); };
                quit.WaitOne();
                return;
            }

            SetProcessDPIAware();
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            form = new Form1();
            Application.Run(form);
        }

        internal static Dictionary<string, object> ReadRuntime()
        {
            string path = Path.Combine(stateDir, "runtime.json");
            if (!File.Exists(path)) return null;
            try
            {
                return Json.Deserialize<Dictionary<string, object>>(File.ReadAllText(path));
            }
            catch
            {
                return null;
            }
        }

        internal static Dictionary<string, object> ControlRequest(string cmd, Dictionary<string, object> parameters, string role = "ui", int timeoutMs = 4000)
        {
            var rt = ReadRuntime();
            if (rt == null) throw new InvalidOperationException("console is not running (runtime.json missing)");
            int port = Convert.ToInt32(rt["control_port"]);
            string token = Convert.ToString(rt["token"]);
            using (var client = new TcpClient())
            {
                var connect = client.BeginConnect("127.0.0.1", port, null, null);
                if (!connect.AsyncWaitHandle.WaitOne(timeoutMs)) throw new TimeoutException("control connect timed out");
                client.EndConnect(connect);
                client.ReceiveTimeout = timeoutMs;
                using (var stream = client.GetStream())
                using (var reader = new StreamReader(stream, new UTF8Encoding(false)))
                using (var writer = new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\n" })
                {
                    writer.WriteLine(Json.Serialize(new Dictionary<string, object> { { "id", 1 }, { "cmd", "hello" }, { "token", token }, { "role", role } }));
                    var hello = ReadResponse(reader, 1);
                    if (!Convert.ToBoolean(hello["ok"])) throw new InvalidOperationException("control authentication failed");
                    writer.WriteLine(Json.Serialize(new Dictionary<string, object> { { "id", 2 }, { "cmd", cmd }, { "params", parameters ?? new Dictionary<string, object>() } }));
                    var response = ReadResponse(reader, 2);
                    if (!Convert.ToBoolean(response["ok"]))
                    {
                        var err = response.ContainsKey("error") ? response["error"] as Dictionary<string, object> : null;
                        throw new InvalidOperationException(err != null ? Convert.ToString(err["message"]) : "control command failed");
                    }
                    return response.ContainsKey("result") ? response["result"] as Dictionary<string, object> : new Dictionary<string, object>();
                }
            }
        }

        private static Dictionary<string, object> ReadResponse(StreamReader reader, int expectedId)
        {
            for (int i = 0; i < 100; i++)
            {
                string line = reader.ReadLine();
                if (line == null) throw new IOException("control connection closed");
                if (line.Trim().Length == 0) continue;
                var msg = Json.Deserialize<Dictionary<string, object>>(line);
                if (!msg.ContainsKey("id") || Convert.ToInt32(msg["id"]) != expectedId) continue;
                return msg;
            }
            throw new IOException("too many control messages");
        }

        private static PipeSecurity CreatePipeSecurity()
        {
            var security = new PipeSecurity();
            var user = WindowsIdentity.GetCurrent().User;
            security.AddAccessRule(new PipeAccessRule(user, PipeAccessRights.FullControl, AccessControlType.Allow));
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            security.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
            return security;
        }

        private static void PipeServerLoop()
        {
            while (true)
            {
                NamedPipeServerStream pipe = null;
                try
                {
                    pipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 10, PipeTransmissionMode.Byte, PipeOptions.None, 65536, 65536, CreatePipeSecurity());
                    pipe.WaitForConnection();
                    var accepted = pipe;
                    pipe = null;
                    ThreadPool.QueueUserWorkItem(_ => HandlePipe(accepted));
                }
                catch (Exception ex)
                {
                    if (form != null) form.Log("pipe server error: " + ex.Message);
                    Thread.Sleep(500);
                }
                finally
                {
                    if (pipe != null) pipe.Dispose();
                }
            }
        }

        private static void HandlePipe(NamedPipeServerStream pipe)
        {
            try
            {
                Trace("pipe client accepted");
                using (pipe)
                using (var pipeReader = new StreamReader(pipe, new UTF8Encoding(false)))
                using (var pipeWriter = new StreamWriter(pipe, new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\n" })
                {
                    string helloLine = pipeReader.ReadLine();
                    if (helloLine == null) return;
                    Trace("pipe hello: " + helloLine);
                    var hello = Json.Deserialize<Dictionary<string, object>>(helloLine);
                    var rt = ReadRuntime();
                    if (rt == null)
                    {
                        Trace("runtime.json missing");
                        pipeWriter.WriteLine(Json.Serialize(new Dictionary<string, object> { { "id", hello.ContainsKey("id") ? hello["id"] : 0 }, { "ok", false }, { "error", new Dictionary<string, object> { { "code", "OFFLINE" }, { "message", "console is not running" } } } }));
                        return;
                    }

                    using (var control = new TcpClient())
                    {
                        control.Connect("127.0.0.1", Convert.ToInt32(rt["control_port"]));
                        Trace("control connected");
                        using (var controlStream = control.GetStream())
                        using (var controlReader = new StreamReader(controlStream, new UTF8Encoding(false)))
                        using (var controlWriter = new StreamWriter(controlStream, new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\n" })
                        {
                            controlWriter.WriteLine(Json.Serialize(new Dictionary<string, object> { { "id", 1 }, { "cmd", "hello" }, { "token", Convert.ToString(rt["token"]) }, { "role", "bridge" } }));
                            string auth = null;
                            Dictionary<string, object> authMsg = null;
                            for (int i = 0; i < 20; i++)
                            {
                                auth = controlReader.ReadLine();
                                if (auth == null) break;
                                var candidate = Json.Deserialize<Dictionary<string, object>>(auth);
                                if (candidate.ContainsKey("id")) { authMsg = candidate; break; }
                            }
                            Trace("control auth: " + auth);
                            if (authMsg == null || !Convert.ToBoolean(authMsg["ok"]))
                            {
                                pipeWriter.WriteLine(Json.Serialize(new Dictionary<string, object> { { "id", hello.ContainsKey("id") ? hello["id"] : 0 }, { "ok", false }, { "error", new Dictionary<string, object> { { "code", "PERMISSION_DENIED" }, { "message", "console rejected the local bridge" } } } }));
                                return;
                            }
                            var reply = Json.Serialize(new Dictionary<string, object> { { "id", hello.ContainsKey("id") ? hello["id"] : 0 }, { "ok", true }, { "result", new Dictionary<string, object> { { "mode", rt.ContainsKey("mode") ? rt["mode"] : "business" }, { "ca_sha256", rt.ContainsKey("ca_sha256") ? rt["ca_sha256"] : "" } } } });
                            pipeWriter.WriteLine(reply);
                            Trace("pipe hello reply: " + reply);

                            // One request per pipe connection. This keeps the duplex pipe simple:
                            // the server never reads and writes concurrently on the same handle.
                            string request = pipeReader.ReadLine();
                            if (request == null) return;
                            controlWriter.WriteLine(request);
                            var requestMsg = Json.Deserialize<Dictionary<string, object>>(request);
                            int requestId = requestMsg.ContainsKey("id") ? Convert.ToInt32(requestMsg["id"]) : -1;
                            // Command name only: typed text and paths stay out of the activity log.
                            string command = requestMsg.ContainsKey("cmd") ? Convert.ToString(requestMsg["cmd"]) : "?";
                            var requestParams = requestMsg.ContainsKey("params") ? requestMsg["params"] as Dictionary<string, object> : null;
                            if (command == "device_request" && requestParams != null && requestParams.ContainsKey("cmd"))
                                command = Convert.ToString(requestParams["cmd"]);
                            if (form != null && command != "session_status") form.LogMcp(command);
                            for (int i = 0; i < 200; i++)
                            {
                                string line = controlReader.ReadLine();
                                if (line == null) break;
                                pipeWriter.WriteLine(line);
                                var msg = Json.Deserialize<Dictionary<string, object>>(line);
                                if (msg.ContainsKey("id") && Convert.ToInt32(msg["id"]) == requestId) break;
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Trace("pipe client error: " + ex);
                if (form != null) form.Log("pipe client error: " + ex.Message);
            }
        }

        private static void Trace(string message)
        {
            try
            {
                if (string.IsNullOrEmpty(stateDir)) return;
                File.AppendAllText(Path.Combine(stateDir, "console-ui.log"), DateTime.UtcNow.ToString("o") + " " + message + "\r\n");
            }
            catch
            {
                /* ignore tracing failures */
            }
        }
    }

    internal static class Ui
    {
        // Standard controls, system fonts and system colors only. Coordinates are 96-DPI units.
        private static readonly float Scale = ReadScale();

        private static float ReadScale()
        {
            using (var g = Graphics.FromHwnd(IntPtr.Zero)) return g.DpiX / 96f;
        }

        internal static int Px(int value) { return (int)Math.Round(value * Scale); }

        internal static T Place<T>(Control parent, T control, int x, int y, int w, int h,
                                   AnchorStyles anchor = AnchorStyles.Top | AnchorStyles.Left) where T : Control
        {
            control.SetBounds(Px(x), Px(y), Px(w), Px(h));
            parent.Controls.Add(control);
            control.Anchor = anchor;
            return control;
        }

        internal static Button Button(Control parent, string text, int x, int y, EventHandler handler, AnchorStyles anchor)
        {
            var b = Place(parent, new Button { Text = text, UseVisualStyleBackColor = true }, x, y, 88, 26, anchor);
            b.Click += handler;
            return b;
        }

        internal static string Fingerprint(string hex)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < hex.Length; i += 8)
            {
                if (i != 0) sb.Append(' ');
                sb.Append(hex.Substring(i, Math.Min(8, hex.Length - i)));
            }
            return sb.ToString().ToUpperInvariant();
        }
    }

    internal sealed class PairDialog : Form
    {
        internal readonly string RequestId;
        internal Action<bool> Decision;
        private readonly Button yes, no;

        internal PairDialog(Dictionary<string, object> request)
        {
            RequestId = Convert.ToString(request["id"]);
            string fp = Ui.Fingerprint(Convert.ToString(request["fingerprint"]));
            SuspendLayout();
            Text = "Device pairing request";
            Font = SystemFonts.MessageBoxFont;
            AutoScaleMode = AutoScaleMode.None;
            StartPosition = FormStartPosition.Manual;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = ShowInTaskbar = false;
            ClientSize = new Size(Ui.Px(420), Ui.Px(226));
            Ui.Place(this, new Label { Text = "Request from " + Convert.ToString(request["peer"]) + ".\r\nAllow only if the code matches the one on the device." }, 14, 14, 392, 42);
            var box = Ui.Place(this, new GroupBox { Text = "Device code" }, 14, 62, 392, 66);
            Ui.Place(box, new Label
            {
                Text = fp.Substring(0, 17),
                Font = new Font(FontFamily.GenericMonospace, 18f, FontStyle.Bold),
                TextAlign = ContentAlignment.MiddleCenter
            }, 8, 20, 376, 38);
            Ui.Place(this, new Label { Text = "Pairing allows connections. Set MCP access separately in the main window." }, 14, 140, 392, 36);
            yes = Ui.Button(this, "&Allow", 224, 186, (s, e) => Finish(true), AnchorStyles.Top | AnchorStyles.Left);
            no = Ui.Button(this, "&Deny", 318, 186, (s, e) => Finish(false), AnchorStyles.Top | AnchorStyles.Left);
            CancelButton = no;
            ActiveControl = no;
            ResumeLayout(false);
            PerformLayout();
            FormClosing += (s, e) =>
            {
                if (Decision != null && e.CloseReason == CloseReason.UserClosing) Finish(false);
            };
        }

        private void Finish(bool allow)
        {
            var handler = Decision;
            if (handler == null) return;
            Decision = null;
            yes.Enabled = no.Enabled = false;
            handler(allow);
            Close();
        }
    }

    internal sealed class SessionInfo
    {
        internal string Id;
        internal int Epoch;
        internal DateTime? Expires;
        internal readonly HashSet<string> Granted = new HashSet<string>();
        internal bool Open { get { return Granted.Count > 0 && (Expires == null || Expires > DateTime.UtcNow); } }
        internal bool Has(string capability) { return Open && Granted.Contains(capability); }
    }

    internal sealed class Form1 : Form
    {
        private readonly TextBox address = new TextBox();
        private readonly NumericUpDown port = new NumericUpDown { Minimum = 1, Maximum = 65535, Value = 48622 };
        private readonly ToolStripMenuItem startServer, stopServer;
        private bool listening;
        private string lastError;
        private readonly ListView devices = new ListView();
        private readonly Label current;
        private readonly RadioButton none, view, control;
        private readonly Button apply;
        private readonly TextBox log = new TextBox();
        private readonly ToolStripMenuItem accept, disconnect, revoke;
        private readonly ToolStripStatusLabel serviceText = new ToolStripStatusLabel();
        private readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        private readonly Dictionary<string, SessionInfo> sessions = new Dictionary<string, SessionInfo>();
        private PairDialog prompt;
        private string handledId, shownGrant, caFingerprint = "", listen = "";
        private bool service, accepting, inbox, pairing, updating;
        private DateTime lastRefresh = DateTime.MinValue;

        internal Form1()
        {
            SuspendLayout();
            Text = Application.ProductName;
            Font = SystemFonts.MessageBoxFont;
            AutoScaleMode = AutoScaleMode.None;
            ClientSize = new Size(Ui.Px(764), Ui.Px(396));
            StartPosition = FormStartPosition.CenterScreen;

            var menu = new MenuStrip();
            var serverMenu = new ToolStripMenuItem("&Server");
            startServer = new ToolStripMenuItem("&Start server", null, (s, e) => StartServer());
            stopServer = new ToolStripMenuItem("S&top server", null, (s, e) => RunControl("server_stop", null));
            serverMenu.DropDownItems.AddRange(new ToolStripItem[] { startServer, stopServer, new ToolStripSeparator(),
                new ToolStripMenuItem("E&xit", null, (s, e) => Close()) });
            var deviceMenu = new ToolStripMenuItem("&Device");
            disconnect = new ToolStripMenuItem("Dis&connect", null, (s, e) => CloseSession());
            revoke = new ToolStripMenuItem("&Revoke pairing...", null, (s, e) => RevokeSelected());
            deviceMenu.DropDownItems.AddRange(new ToolStripItem[] { disconnect, revoke });
            deviceMenu.DropDownOpening += (s, e) => UpdateActions();
            var pairMenu = new ToolStripMenuItem("&Pairing");
            accept = new ToolStripMenuItem("&Accept pairing requests", null, (s, e) => RunControl(accept.Checked ? "pairing_stop" : "pairing_start", null));
            pairMenu.DropDownItems.AddRange(new ToolStripItem[] { accept,
                new ToolStripMenuItem("Certificate &fingerprint...", null, (s, e) => MessageBox.Show(this, caFingerprint, "Console certificate fingerprint (SHA-256)")) });
            var mcpMenu = new ToolStripMenuItem("&MCP");
            mcpMenu.DropDownItems.Add(new ToolStripMenuItem("Copy &MCP configuration", null, (s, e) => CopyMcpConfig()) { Enabled = Program.McpCommand != null });
            var about = new ToolStripMenuItem("&About", null, (s, e) =>
                MessageBox.Show(this, Text + " " + typeof(Form1).Assembly.GetName().Version.ToString(3),
                    "About " + Text, MessageBoxButtons.OK, MessageBoxIcon.Information));
            menu.Items.AddRange(new ToolStripItem[] { serverMenu, deviceMenu, pairMenu, mcpMenu, about });
            MainMenuStrip = menu;

            const AnchorStyles wide = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            const AnchorStyles right = AnchorStyles.Top | AnchorStyles.Right;
            Ui.Place(this, new Label { Text = "Listen IP" }, 14, 38, 62, 20);
            Ui.Place(this, address, 78, 34, 158, 24);
            Ui.Place(this, new Label { Text = "Port" }, 252, 38, 36, 20);
            Ui.Place(this, port, 292, 34, 82, 24);
            current = Ui.Place(this, new Label { TextAlign = ContentAlignment.MiddleRight }, 380, 34, 370, 24, wide);
            devices.View = View.Details;
            devices.FullRowSelect = true;
            devices.MultiSelect = false;
            devices.HideSelection = false;
            devices.HeaderStyle = ColumnHeaderStyle.Nonclickable;
            devices.ShowItemToolTips = true;
            devices.Columns.Add("Client OS", 174);
            devices.Columns.Add("Device ID", 118);
            devices.Columns.Add("Status", 80);
            devices.Columns.Add("Version", 78);
            devices.Columns.Add("MCP access", 107);
            devices.Columns.Add("Last MCP access", 156);
            devices.SelectedIndexChanged += (s, e) => { if (!updating) UpdateActions(); };
            devices.MouseUp += ShowDeviceMenu;
            Ui.Place(this, devices, 12, 68, 740, 128, wide);

            var access = Ui.Place(this, new GroupBox { Text = "MCP access" }, 12, 204, 740, 62, wide);
            none = Ui.Place(access, new RadioButton { Text = "&No access", Checked = true }, 16, 24, 104, 22);
            view = Ui.Place(access, new RadioButton { Text = "&Read-only" }, 132, 24, 104, 22);
            control = Ui.Place(access, new RadioButton { Text = "&Full access" }, 248, 24, 104, 22);
            Ui.Place(access, new Label { Text = "Includes files. Read-only after 30 min idle.", ForeColor = SystemColors.GrayText },
                358, 28, 260, 20, wide);
            apply = Ui.Button(access, "&Apply", 638, 22, (s, e) => ApplyAccess(), right);

            log.Multiline = true;
            log.ReadOnly = true;
            log.ScrollBars = ScrollBars.Vertical;
            Ui.Place(this, log, 12, 276, 740, 84, wide | AnchorStyles.Bottom);

            var strip = new StatusStrip();
            serviceText.Spring = true;
            serviceText.TextAlign = ContentAlignment.MiddleLeft;
            strip.Items.Add(serviceText);
            Controls.Add(strip);
            Controls.Add(menu);
            ResumeLayout(false);
            PerformLayout();
            MinimumSize = Size;
            foreach (ColumnHeader c in devices.Columns) c.Width = Ui.Px(c.Width);

            timer.Interval = 650;
            timer.Tick += (s, e) => RefreshStatus();
            Shown += (s, e) => { RefreshStatus(); timer.Start(); };
            FormClosing += (s, e) => { timer.Stop(); Dismiss(); };
            UpdateActions();
        }

        internal void Log(string text)
        {
            if (IsDisposed || Disposing || !IsHandleCreated) return;
            if (InvokeRequired) { BeginInvoke(new Action<string>(Log), text); return; }
            if (log.TextLength > 28000) log.Clear();
            log.AppendText(DateTime.Now.ToString("HH:mm:ss") + "  " + text + "\r\n");
        }

        internal void LogMcp(string command)
        {
            if (IsDisposed || Disposing || !IsHandleCreated) return;
            if (InvokeRequired) { BeginInvoke(new Action<string>(LogMcp), command); return; }
            Log("MCP call: " + command);
        }

        private string SelectedId { get { return devices.SelectedItems.Count == 1 ? devices.SelectedItems[0].Name : null; } }

        private SessionInfo SelectedSession
        {
            get
            {
                SessionInfo s;
                string id = SelectedId;
                return id != null && sessions.TryGetValue(id, out s) ? s : null;
            }
        }

        private bool RunControl(string cmd, Dictionary<string, object> args)
        {
            try
            {
                Program.ControlRequest(cmd, args);
                lastRefresh = DateTime.MinValue;
                RefreshStatus();
                return true;
            }
            catch (Exception ex)
            {
                Log("Action failed: " + ex.Message);
                MessageBox.Show(this, ex.Message, "Action failed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return false;
            }
        }

        private void StartServer()
        {
            System.Net.IPAddress ip;
            if (!System.Net.IPAddress.TryParse(address.Text.Trim(), out ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            {
                MessageBox.Show(this, "Enter a local IPv4 address.", "Listen IP");
                return;
            }
            RunControl("server_start", new Dictionary<string, object> { { "host", ip.ToString() }, { "port", (int)port.Value } });
        }

        private void ApplyAccess()
        {
            var session = SelectedSession;
            if (session == null) return;
            if (none.Checked) { StopAccess(); return; }
            var caps = new List<object> { "metrics.read", "desktop.view" };
            if (control.Checked) caps.AddRange(new[] { "desktop.control", "files.read", "files.export" });
            var args = new Dictionary<string, object> { { "session_id", session.Id }, { "capabilities", caps } };
            if (!control.Checked) args["until_disconnect"] = true;
            if (RunControl("grant", args))
                Log(control.Checked ? "Full access granted, including shared files." : "Read-only access granted.");
        }

        private void StopAccess()
        {
            var session = SelectedSession;
            if (session == null) return;
            if (RunControl("stop_viewing", new Dictionary<string, object> { { "session_id", session.Id } })) Log("MCP access stopped.");
        }

        private void CloseSession()
        {
            var session = SelectedSession;
            if (session != null) RunControl("session_close", new Dictionary<string, object> { { "session_id", session.Id } });
        }

        private void ShowDeviceMenu(object sender, MouseEventArgs e)
        {
            if (e.Button != MouseButtons.Right || !service) return;
            var row = devices.GetItemAt(e.X, e.Y);
            if (row == null) return;
            row.Selected = row.Focused = true;
            // Bind the action to the clicked identity even if the list refreshes.
            string id = row.Name;
            var menu = new ContextMenuStrip();
            menu.Items.Add("&Delete client...", null, (s, args) => DeleteClient(id));
            menu.Closed += (s, args) => BeginInvoke(new Action(menu.Dispose));
            menu.Show(devices, e.Location);
        }

        private void DeleteClient(string id)
        {
            if (!devices.Items.ContainsKey(id)) return;
            string message = "Delete client " + id + "?\r\n\r\n" +
                "This disconnects the client and removes its pairing from this server. " +
                "To connect again, unpair on the client and pair again.";
            if (MessageBox.Show(this, message, "Delete client", MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            if (RunControl("delete_device", new Dictionary<string, object> { { "device_id", id } }))
                Log("Deleted client " + id + ".");
        }

        private void RevokeSelected()
        {
            string id = SelectedId;
            if (id == null) return;
            if (MessageBox.Show(this, "Revoke pairing for device " + id.Substring(0, 8) + "?\r\nThe device will disconnect and must pair again.", "Revoke pairing",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes)
                RunControl("revoke_device", new Dictionary<string, object> { { "device_id", id } });
        }

        private void CopyMcpConfig()
        {
            try
            {
                bool script = Program.McpCommand.EndsWith(".mjs", StringComparison.OrdinalIgnoreCase);
                var server = new {
                    command = script ? "node" : "cmd",
                    args = script ? new[] { Program.McpCommand } : new[] { "/c", Program.McpCommand }
                };
                var config = new { mcpServers = new { nt6bridge = server } };
                Clipboard.SetText(new JavaScriptSerializer().Serialize(config));
                Log("MCP configuration copied. Paste it into a client that supports mcpServers JSON.");
            }
            catch (Exception ex) { Log("Copy failed: " + ex.Message); }
        }

        private void Dismiss()
        {
            var box = prompt;
            prompt = null;
            if (box != null && !box.IsDisposed) { box.Decision = null; box.Close(); }
        }

        private void ShowRequest(Dictionary<string, object> request)
        {
            if (request == null) { Dismiss(); handledId = null; return; }
            string id = Convert.ToString(request["id"]);
            string fp = Convert.ToString(request["fingerprint"]);
            if (id == handledId || (prompt != null && id == prompt.RequestId)) return;
            if (id.Length != 32 || fp.Length != 64) return;
            Dismiss();
            if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
            var box = new PairDialog(request);
            prompt = box;
            box.Decision = allow =>
            {
                handledId = id;
                prompt = null;
                try
                {
                    Program.ControlRequest("pairing_decide", new Dictionary<string, object> { { "id", id }, { "fingerprint", fp }, { "approve", allow } });
                    Log(allow ? "Pairing approved. Waiting for the device to connect." : "Pairing declined.");
                    lastRefresh = DateTime.MinValue;
                }
                catch (Exception ex) { Log("Pairing request ended or failed: " + ex.Message); }
            };
            Log("New pairing request received.");
            box.Location = new Point(Left + (Width - box.Width) / 2, Top + (Height - box.Height) / 2);
            box.Show(this);
            box.Activate();
        }

        private void RefreshStatus()
        {
            try
            {
                var rt = Program.ReadRuntime();
                if (rt == null) { service = false; sessions.Clear(); Dismiss(); UpdateActions(); return; }
                string endpoint = Convert.ToString(rt["listen"]);
                listening = Convert.ToBoolean(rt["listening"]);
                if (listen != endpoint)
                {
                    listen = endpoint;
                    int split = listen.LastIndexOf(':');
                    address.Text = listen.Substring(0, split);
                    port.Value = int.Parse(listen.Substring(split + 1));
                }
                string error = Convert.ToString(rt["listen_error"]);
                if (!String.IsNullOrEmpty(error) && error != lastError) Log(error);
                lastError = error;
                caFingerprint = Ui.Fingerprint(Convert.ToString(rt["ca_sha256"]));
                inbox = rt.ContainsKey("inbox") && Convert.ToBoolean(rt["inbox"]);
                accepting = inbox && Convert.ToBoolean(rt["accepting"]);
                pairing = Convert.ToString(rt["mode"]) == "pairing";
                if ((DateTime.UtcNow - lastRefresh).TotalSeconds >= 1.2)
                {
                    lastRefresh = DateTime.UtcNow;
                    RefreshDevices();
                }
                if (service) ShowRequest(rt.ContainsKey("approval") ? rt["approval"] as Dictionary<string, object> : null);
                UpdateActions();
            }
            catch (Exception ex)
            {
                if (service) Log("Local service interrupted: " + ex.Message);
                service = false;
                sessions.Clear();
                Dismiss();
                UpdateActions();
            }
        }

        private static string Describe(SessionInfo s)
        {
            if (s == null) return "";
            if (!s.Open) return "No access";
            return s.Has("desktop.control") ? "Full access" : "Read-only";
        }

        private void UpdateActions()
        {
            if (updating || apply == null) return;
            string id = SelectedId;
            var session = SelectedSession;
            bool ready = service && listening && session != null && !pairing;
            startServer.Enabled = service && !listening;
            stopServer.Enabled = service && listening;
            address.Enabled = port.Enabled = startServer.Enabled;

            // Follow the real grant when it changes, but keep a choice the user has not applied yet.
            string key = session == null ? id : session.Id + ":" + session.Epoch + ":" + session.Open;
            if (key != shownGrant)
            {
                shownGrant = key;
                updating = true;
                control.Checked = session != null && session.Has("desktop.control");
                view.Checked = session != null && session.Open && !control.Checked;
                none.Checked = !control.Checked && !view.Checked;
                updating = false;
            }

            none.Enabled = view.Enabled = control.Enabled = apply.Enabled = ready;
            disconnect.Enabled = service && session != null;
            revoke.Enabled = service && id != null && !(bool)devices.SelectedItems[0].Tag;
            accept.Enabled = service && listening;
            accept.Checked = accepting || pairing;

            current.ForeColor = service && listening ? Color.SeaGreen : Color.Firebrick;
            current.Text = !service ? "Service offline" : listening ? "Listening" : "Stopped";
            serviceText.Text = !service ? "Local service unavailable" : !listening ? "Edit the address, then choose Server > Start server"
                : devices.Items.Count == 0 ? "Waiting for a device" : sessions.Count + " online";
        }

        private void RefreshDevices()
        {
            var list = (System.Collections.IEnumerable)Program.ControlRequest("device_list", null)["devices"];
            var live = (System.Collections.IEnumerable)Program.ControlRequest("session_status", null)["sessions"];
            sessions.Clear();
            foreach (Dictionary<string, object> s in live)
            {
                var info = new SessionInfo { Id = Convert.ToString(s["session_id"]), Epoch = Convert.ToInt32(s["grant_epoch"]) };
                foreach (object c in (System.Collections.IEnumerable)s["granted"]) info.Granted.Add(Convert.ToString(c));
                DateTime until;
                if (DateTime.TryParse(Convert.ToString(s["expires_at"]), out until)) info.Expires = until.ToUniversalTime();
                sessions[Convert.ToString(s["device_id"])] = info;
            }
            string selected = SelectedId;
            var seen = new HashSet<string>();
            updating = true;
            devices.BeginUpdate();
            try
            {
                foreach (Dictionary<string, object> d in list)
                {
                    string id = Convert.ToString(d["device_id"]);
                    seen.Add(id);
                    var row = devices.Items[id];
                    if (row == null)
                    {
                        row = new ListViewItem(new string[] { "", "", "", "", "", "" }) { Name = id, Tag = false };
                        devices.Items.Add(row);
                    }
                    SessionInfo info;
                    sessions.TryGetValue(id, out info);
                    bool revoked = Convert.ToBoolean(d["revoked"]);
                    row.Tag = revoked;
                    DateTime when;
                    string os = Convert.ToString(d["os"]);
                    SetText(row, 0, String.IsNullOrEmpty(os) ? "Unknown" : os);
                    SetText(row, 1, id.Substring(0, Math.Min(id.Length, 12)));
                    row.ToolTipText = id;
                    SetText(row, 2, revoked ? "Revoked" : info != null ? "Online" : "Offline");
                    SetText(row, 3, Convert.ToString(d["agent_version"]));
                    SetText(row, 4, Describe(info));
                    SetText(row, 5, DateTime.TryParse(Convert.ToString(d["last_mcp_at"]), out when)
                        ? when.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") : "-");
                }
                for (int i = devices.Items.Count - 1; i >= 0; i--)
                    if (!seen.Contains(devices.Items[i].Name)) devices.Items.RemoveAt(i);
                if (selected == null && sessions.Count == 1)
                    foreach (string id in sessions.Keys)
                        if (devices.Items.ContainsKey(id)) devices.Items[id].Selected = true;
                service = true;
            }
            finally { devices.EndUpdate(); updating = false; }
        }

        private static void SetText(ListViewItem row, int column, string text)
        {
            if (row.SubItems[column].Text != text) row.SubItems[column].Text = text;
        }
    }
}
