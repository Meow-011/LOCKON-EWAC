"""
The rig's own hardware: the adapters and ports it can see, the hardware test,
and the antenna benchmark.

Part of `IPCHandler` (`ipc/handler.py`), split out by subject: the dispatch
table there routes to these methods by name.
"""
import threading
import time

from gps.reader import GPSReader
from rf import freq_to_channel


class HardwareMixin:
    def _handle_get_interfaces(self, data):
        interfaces = []
        try:
            interfaces = self.wifi.get_available_interfaces()
        except Exception as e:
            self.emit("error", {"message": f"WiFi Error: {str(e)}"})
            
        com_ports = []
        try:
            com_ports = GPSReader.get_available_ports()
        except Exception as e:
            self.emit("error", {"message": f"Serial Error: {str(e)}"})
            
        self.emit("interfaces_list", {
            "interfaces": interfaces,
            "com_ports": com_ports
        })

    def _handle_test_hardware(self, data):
        """Run a temporary diagnostic test for GPS and Wi-Fi"""
        com_port = data.get("com_port", "COM3")
        baud_rate = self._bounded_int(data.get("baud_rate"), 9600, 300, 921600)
        interface_name = data.get("interface_name", None)
        
        def run_test():
            self.emit("diagnostic_log", {"message": "[SYSTEM] Initiating hardware diagnostic..."})
            self.emit("diagnostic_log", {"message": "----------------------------------------"})
            
            # 1. Test GPS
            #
            # A serial port is exclusive on Windows, so opening a second handle
            # to one this engine already holds fails with "Access is denied" —
            # the diagnostic was competing with our own running scan and blaming
            # the hardware for it. If the scan already owns the port, read from
            # the handle it has instead of fighting for a new one.
            import serial
            from gps.reader import describe_serial_error

            if self.gps.is_connected() and self.gps.port == com_port:
                self.emit("diagnostic_log", {"message": f"[GPS] {com_port} is already open for the active scan - reading from that connection."})
                lines_read = 0
                deadline = time.time() + 6
                while lines_read < 8 and time.time() < deadline:
                    try:
                        raw = self.gps.serial.readline().decode('ascii', errors='ignore').strip()
                    except Exception as e:
                        self.emit("diagnostic_log", {"message": f"[GPS ERROR] Read failed: {e}"})
                        break
                    if raw:
                        self.emit("diagnostic_log", {"message": f"[GPS RAW] {raw}"})
                        lines_read += 1
                if lines_read == 0:
                    self.emit("diagnostic_log", {"message": "[GPS WARNING] Port is open but silent. The receiver may still be acquiring, or it has no sky view."})
            else:
                self.emit("diagnostic_log", {"message": f"[GPS] Opening port {com_port} at {baud_rate} baud..."})
                try:
                    with serial.Serial(com_port, baud_rate, timeout=1) as ser:
                        self.emit("diagnostic_log", {"message": "[GPS] Port opened successfully. Reading NMEA stream..."})
                        lines_read = 0
                        for _ in range(8): # Read a few lines
                            line = ser.readline().decode('ascii', errors='ignore').strip()
                            if line:
                                self.emit("diagnostic_log", {"message": f"[GPS RAW] {line}"})
                                lines_read += 1
                        if lines_read == 0:
                            self.emit("diagnostic_log", {"message": f"[GPS WARNING] No data received from {com_port}. Device might be initializing or indoors."})
                except Exception as e:
                    # Report the cause, not the errno. "Access is denied" tells
                    # the operator nothing they can act on.
                    self.emit("diagnostic_log", {"message": f"[GPS ERROR] {describe_serial_error(com_port, e)}"})
                    if self.scanning:
                        self.emit("diagnostic_log", {"message": "[GPS HINT] A scan is currently running. Stop it and test again."})
                
            self.emit("diagnostic_log", {"message": "----------------------------------------"})
            
            # 2. Test Wi-Fi
            import pywifi
            self.emit("diagnostic_log", {"message": "[WIFI] Initializing PyWiFi adapter..."})
            try:
                wifi = pywifi.PyWiFi()
                interfaces = wifi.interfaces()
                iface = None
                
                if interfaces:
                    if interface_name:
                        for i in interfaces:
                            if i.name() == interface_name:
                                iface = i
                                break
                        if not iface:
                            # It used to fall back silently and then print
                            # "Selected interface: <the other one>", so a test of
                            # an unplugged dongle passed on the built-in card.
                            self.emit("diagnostic_log", {"message": (
                                f"[WIFI WARNING] The selected adapter '{interface_name}' is not connected. "
                                f"Testing '{interfaces[0].name()}' instead - choose it under Hardware "
                                "Interfaces to use it for scanning.")})
                    if not iface:
                        iface = interfaces[0]

                    self.emit("diagnostic_log", {"message": f"[WIFI] Selected interface: {iface.name()}"})
                    self.emit("diagnostic_log", {"message": "[WIFI] Triggering active scan (3 seconds)..."})
                    iface.scan()
                    time.sleep(3)
                    results = iface.scan_results()
                    self.emit("diagnostic_log", {"message": f"[WIFI SUCCESS] Discovered {len(results)} access points nearby."})
                else:
                    self.emit("diagnostic_log", {"message": "[WIFI WARNING] No Wi-Fi interfaces found on this system."})
            except Exception as e:
                self.emit("diagnostic_log", {"message": f"[WIFI ERROR] {str(e)}"})
                
            self.emit("diagnostic_log", {"message": "----------------------------------------"})
            self.emit("diagnostic_log", {"message": "[SYSTEM] Diagnostic complete."})
            self.emit("diagnostic_complete", {})

        threading.Thread(target=run_test, daemon=True).start()

    def _handle_run_benchmark(self, data):
        """Run a full Wi-Fi environment scan for antenna benchmarking"""
        interface_name = data.get("interface_name", None)

        def run_benchmark():
            start_time = time.time()
            try:
                import pywifi
                wifi = pywifi.PyWiFi()
                interfaces = wifi.interfaces()
                iface = None

                if interfaces:
                    if interface_name:
                        for i in interfaces:
                            if i.name() == interface_name:
                                iface = i
                                break
                        if not iface:
                            # Refused, not substituted. A benchmark is filed under
                            # the adapter it names; measuring the built-in card
                            # because the dongle was unplugged, and filing it as
                            # the dongle, is the comparison this exists to make,
                            # made wrong.
                            self.emit("benchmark_error", {"message": (
                                f"The selected adapter '{interface_name}' is not connected, so it cannot be "
                                "benchmarked. Plug it in, or choose an adapter that is.")})
                            return
                    if not iface:
                        iface = interfaces[0]

                    # Multi-pass scan for thorough coverage
                    seen = {}  # bssid -> {rssi, freq}
                    NUM_PASSES = 3
                    PASS_WAIT = 4  # seconds per pass

                    for scan_pass in range(NUM_PASSES):
                        iface.scan()
                        time.sleep(PASS_WAIT)
                        results = iface.scan_results()

                        for r in results:
                            bssid = getattr(r, 'bssid', '') or ''
                            if not bssid:
                                continue
                            rssi = getattr(r, 'signal', -100) or -100
                            # Try multiple attribute names for frequency
                            freq = getattr(r, 'freq', 0) or getattr(r, 'frequency', 0) or 0

                            # Keep strongest RSSI per BSSID
                            if bssid not in seen or rssi > seen[bssid]['rssi']:
                                seen[bssid] = {'rssi': rssi, 'freq': freq}

                        self.emit("benchmark_progress", {"aps_found": len(seen)})

                    # Build final results
                    rssi_values = []
                    channels = []
                    for info in seen.values():
                        rssi_values.append(info['rssi'])
                        channels.append(freq_to_channel(info['freq']))

                    duration_ms = int((time.time() - start_time) * 1000)
                    self.emit("benchmark_result", {
                        # The adapter actually measured, so the record names it.
                        "interface": iface.name(),
                        "rssi_values": rssi_values,
                        "channels": channels,
                        "total_aps": len(rssi_values),
                        "duration_ms": duration_ms
                    })
                else:
                    self.emit("benchmark_error", {"message": "No Wi-Fi interfaces found."})
            except Exception as e:
                self.emit("benchmark_error", {"message": str(e)})

        threading.Thread(target=run_benchmark, daemon=True).start()
