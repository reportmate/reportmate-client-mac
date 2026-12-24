import Compression
import Foundation

/// Peripherals module processor - Comprehensive peripheral device collection
/// Based on MunkiReport patterns for peripheral device collection
/// Reference: https://github.com/munkireport/usb, bluetooth, displays
/// No Python - uses osquery for: usb_devices, audio_devices, system_controls
/// Bash fallback for: Bluetooth, printers, Thunderbolt, input devices, tablets
///
/// Categories collected:
/// - USB Devices (hubs, storage, peripherals)
/// - Input Devices (keyboards, mice, trackpads, graphics tablets)
/// - Audio Devices (speakers, microphones, interfaces)
/// - Bluetooth Devices (paired and connected)
/// - Cameras (built-in and external)
/// - Thunderbolt Devices
/// - Printers (CUPS, network, direct-connect) - HIGH EMPHASIS
/// - Scanners
/// - External Storage (USB drives, SD cards, external SSDs)
///
/// NOTE: Displays are NOT collected here - they are part of Hardware module
public class PeripheralsModuleProcessor: BaseModuleProcessor, @unchecked Sendable {
    /// A PPD's text. CUPS commonly stores PPDs gzip-compressed, and vendor PPDs are
    /// not always UTF-8, so the bytes decide how the file is read. Input and output
    /// are bounded so one bad file cannot stall collection or exhaust memory.
    static func readPPDContent(
        atPath path: String,
        maxBytes: Int = 16 * 1024 * 1024
    ) throws -> String {
        let url = URL(fileURLWithPath: path).resolvingSymlinksInPath()
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        guard attributes[.type] as? FileAttributeType == .typeRegular,
              (attributes[.size] as? NSNumber)?.intValue ?? Int.max <= maxBytes else {
            throw CocoaError(.fileReadTooLarge)
        }

        var data = try Data(contentsOf: url)
        if data.starts(with: [0x1F, 0x8B]) {
            data = try gunzip(data, maxBytes: maxBytes)
        }
        return String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) ?? ""
    }

    /// Inflates one gzip member in-process. Spawning gzip with a timeout failed under
    /// the background priority the scheduled runs use: the child could outlive the
    /// timeout, and a valid file was then reported as corrupt.
    static func gunzip(_ data: Data, maxBytes: Int) throws -> Data {
        let corrupt = CocoaError(.fileReadCorruptFile)
        let bytes = [UInt8](data)
        guard bytes.count >= 18, bytes[0] == 0x1F, bytes[1] == 0x8B, bytes[2] == 8 else { throw corrupt }

        let flags = bytes[3]
        let end = bytes.count - 8
        var offset = 10
        if flags & 0x04 != 0 {
            guard offset + 2 <= end else { throw corrupt }
            offset += 2 + (Int(bytes[offset]) | (Int(bytes[offset + 1]) << 8))
        }
        for flag: UInt8 in [0x08, 0x10] where flags & flag != 0 {
            while offset < end, bytes[offset] != 0 { offset += 1 }
            offset += 1
        }
        if flags & 0x02 != 0 { offset += 2 }
        guard offset < end else { throw corrupt }

        let stream = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
        defer { stream.deallocate() }
        guard compression_stream_init(stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else {
            throw corrupt
        }
        defer { compression_stream_destroy(stream) }

        let chunk = 64 * 1024
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: chunk)
        defer { buffer.deallocate() }
        var output = Data()
        try bytes[offset..<end].withUnsafeBufferPointer { source in
            stream.pointee.src_ptr = source.baseAddress!
            stream.pointee.src_size = source.count
            while true {
                stream.pointee.dst_ptr = buffer
                stream.pointee.dst_size = chunk
                let status = compression_stream_process(stream, Int32(bitPattern: COMPRESSION_STREAM_FINALIZE.rawValue))
                let produced = chunk - stream.pointee.dst_size
                output.append(buffer, count: produced)
                if output.count > maxBytes { throw CocoaError(.fileReadTooLarge) }
                switch status {
                case COMPRESSION_STATUS_END:
                    return
                case COMPRESSION_STATUS_OK where produced > 0 || stream.pointee.src_size > 0:
                    continue
                default:
                    throw corrupt
                }
            }
        }

        let size = UInt32(bytes[end + 4]) | UInt32(bytes[end + 5]) << 8
            | UInt32(bytes[end + 6]) << 16 | UInt32(bytes[end + 7]) << 24
        guard size == UInt32(truncatingIfNeeded: output.count) else { throw corrupt }
        return output
    }

    
    public init(configuration: ReportMateConfiguration) {
        super.init(moduleId: "peripherals", configuration: configuration)
    }
    
    // Helper function to get timestamp for logging
    private func timestamp() -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return formatter.string(from: Date())
    }
    
    public override func collectData() async throws -> ModuleData {
        let startTime = Date()
        let totalSteps = 10
        
        // Collect peripheral data with progress tracking
        ConsoleFormatter.writeQueryProgress(queryName: "usb_devices", current: 1, total: totalSteps)
        let usbDevices = try await collectUSBDevices()
        
        ConsoleFormatter.writeQueryProgress(queryName: "input_devices", current: 2, total: totalSteps)
        let inputDevices = try await collectInputDevices()
        
        ConsoleFormatter.writeQueryProgress(queryName: "audio_devices", current: 3, total: totalSteps)
        let audioDevices = try await collectAudioDevices()
        
        ConsoleFormatter.writeQueryProgress(queryName: "bluetooth_devices", current: 4, total: totalSteps)
        let bluetoothDevices = try await collectBluetoothDevices()
        
        ConsoleFormatter.writeQueryProgress(queryName: "camera_devices", current: 5, total: totalSteps)
        let cameraDevices = try await collectCameraDevices()
        
        ConsoleFormatter.writeQueryProgress(queryName: "thunderbolt_devices", current: 6, total: totalSteps)
        let thunderboltDevices = try await collectThunderboltDevices()
        
        ConsoleFormatter.writeQueryProgress(queryName: "printers", current: 7, total: totalSteps)
        let printerInfo = try await collectPrinters()
        
        ConsoleFormatter.writeQueryProgress(queryName: "scanners", current: 8, total: totalSteps)
        let scannerDevices = try await collectScanners()
        
        ConsoleFormatter.writeQueryProgress(queryName: "external_storage", current: 9, total: totalSteps)
        let externalStorage = try await collectExternalStorage()
        
        ConsoleFormatter.writeQueryProgress(queryName: "serial_ports", current: 10, total: totalSteps)
        let serialPorts = try await collectSerialPorts()
        
        let duration = Date().timeIntervalSince(startTime)
        
        // Build structured output matching Windows parity
        let peripheralsData: [String: Any] = [
            "collectedAt": ISO8601DateFormatter().string(from: Date()),
            "usbDevices": usbDevices,
            "inputDevices": inputDevices,
            "audioDevices": audioDevices,
            "bluetoothDevices": bluetoothDevices,
            "cameras": cameraDevices,
            "thunderboltDevices": thunderboltDevices,
            "printers": printerInfo,
            "scanners": scannerDevices,
            "externalStorage": externalStorage,
            "serialPorts": serialPorts
        ]
        
        // Log summary
        print("[\(timestamp())] ─────────────────────────────────────")
        print("[\(timestamp())] Peripherals collection completed in \(String(format: "%.2f", duration)) seconds")
        print("[\(timestamp())]   USB Devices: \(usbDevices.count)")
        print("[\(timestamp())]   Input Devices: \(countInputDevices(inputDevices))")
        print("[\(timestamp())]   Audio Devices: \(audioDevices.count)")
        print("[\(timestamp())]   Bluetooth Devices: \(bluetoothDevices.count)")
        print("[\(timestamp())]   Cameras: \(cameraDevices.count)")
        print("[\(timestamp())]   Thunderbolt Devices: \(thunderboltDevices.count)")
        print("[\(timestamp())]   Printers: \(printerInfo.count)")
        print("[\(timestamp())]   Scanners: \(scannerDevices.count)")
        print("[\(timestamp())]   External Storage: \(externalStorage.count)")
        
        return BaseModuleData(moduleId: moduleId, data: peripheralsData)
    }
    
    // MARK: - Helper Methods for Counting
    
    private func countInputDevices(_ inputDevices: [String: Any]) -> String {
        let keyboards = (inputDevices["keyboards"] as? [[String: Any]])?.count ?? 0
        let mice = (inputDevices["mice"] as? [[String: Any]])?.count ?? 0
        let trackpads = (inputDevices["trackpads"] as? [[String: Any]])?.count ?? 0
        let tablets = (inputDevices["tablets"] as? [[String: Any]])?.count ?? 0
        return "\(keyboards) keyboards, \(mice) mice, \(trackpads) trackpads, \(tablets) tablets"
    }
    
    // MARK: - USB Devices (osquery: usb_devices)
    
    private func collectUSBDevices() async throws -> [[String: Any]] {
        let osqueryScript = """
            SELECT 
                usb_address,
                usb_port,
                vendor,
                vendor_id,
                model,
                model_id,
                serial,
                removable,
                version,
                class
            FROM usb_devices;
            """
        
        // Enhanced bash fallback using system_profiler with more fields
        let bashScript = """
            echo "["
            first=true
            
            system_profiler SPUSBDataType 2>/dev/null | awk '
            BEGIN { name=""; vendor=""; vendor_id=""; product_id=""; serial=""; speed=""; location=""; conn_type=""; power=""; version=""; first=1 }
            /^[[:space:]]+[A-Za-z].*:$/ {
                if (name != "" && name !~ /USB/ && name !~ /Bus/ && name !~ /Host/) {
                    if (!first) printf ","
                    gsub(/"/, "\\\\\\"", name)
                    gsub(/"/, "\\\\\\"", vendor)
                    gsub(/"/, "\\\\\\"", serial)
                    gsub(/"/, "\\\\\\"", speed)
                    gsub(/"/, "\\\\\\"", power)
                    printf "{\\"name\\": \\"%s\\", \\"vendor\\": \\"%s\\", \\"vendorId\\": \\"%s\\", \\"productId\\": \\"%s\\", \\"serial\\": \\"%s\\", \\"speed\\": \\"%s\\", \\"locationId\\": \\"%s\\", \\"connectionType\\": \\"%s\\", \\"powerAllocated\\": \\"%s\\", \\"version\\": \\"%s\\"}", name, vendor, vendor_id, product_id, serial, speed, location, conn_type, power, version
                    first = 0
                }
                gsub(/^[[:space:]]+/, "")
                gsub(/:$/, "")
                name = $0
                vendor = ""; vendor_id = ""; product_id = ""; serial = ""; speed = ""; location = ""; conn_type = ""; power = ""; version = ""
            }
            /Manufacturer:/ { gsub(/.*Manufacturer:[[:space:]]*/, ""); vendor = $0 }
            /Vendor ID:/ { gsub(/.*Vendor ID:[[:space:]]*/, ""); vendor_id = $0 }
            /Product ID:/ { gsub(/.*Product ID:[[:space:]]*/, ""); product_id = $0 }
            /Serial Number:/ { gsub(/.*Serial Number:[[:space:]]*/, ""); serial = $0 }
            /Speed:/ { gsub(/.*Speed:[[:space:]]*/, ""); speed = $0 }
            /Link Speed:/ { gsub(/.*Link Speed:[[:space:]]*/, ""); speed = $0 }
            /Location ID:/ { gsub(/.*Location ID:[[:space:]]*/, ""); location = $0 }
            /Connection Type:/ { gsub(/.*Connection Type:[[:space:]]*/, ""); conn_type = $0 }
            /Power Allocated:/ { gsub(/.*Power Allocated:[[:space:]]*/, ""); power = $0 }
            /USB Product Version:/ { gsub(/.*USB Product Version:[[:space:]]*/, ""); version = $0 }
            END {
                if (name != "" && name !~ /USB/ && name !~ /Bus/ && name !~ /Host/) {
                    if (!first) printf ","
                    gsub(/"/, "\\\\\\"", name)
                    gsub(/"/, "\\\\\\"", vendor)
                    gsub(/"/, "\\\\\\"", serial)
                    gsub(/"/, "\\\\\\"", speed)
                    gsub(/"/, "\\\\\\"", power)
                    printf "{\\"name\\": \\"%s\\", \\"vendor\\": \\"%s\\", \\"vendorId\\": \\"%s\\", \\"productId\\": \\"%s\\", \\"serial\\": \\"%s\\", \\"speed\\": \\"%s\\", \\"locationId\\": \\"%s\\", \\"connectionType\\": \\"%s\\", \\"powerAllocated\\": \\"%s\\", \\"version\\": \\"%s\\"}", name, vendor, vendor_id, product_id, serial, speed, location, conn_type, power, version
                }
            }
            '
            
            echo "]"
            """
        
        let result = try await executeWithFallback(osquery: osqueryScript, bash: bashScript)
        
        var devices: [[String: Any]] = []
        if let items = result["items"] as? [[String: Any]] {
            devices = items
        }
        
        return devices.map { device in
            let name = device["name"] as? String ?? device["model"] as? String ?? "Unknown USB Device"
            let deviceType = determineUSBDeviceType(name: name, deviceClass: device["class"] as? String ?? "")
            
            // Determine connection type (removable vs built-in)
            let connectionType = device["connectionType"] as? String ?? 
                                (device["removable"] as? String == "1" ? "Removable" : "Built-in")
            
            return [
                "name": name,
                "vendor": device["vendor"] as? String ?? "",
                "vendorId": device["vendor_id"] as? String ?? device["vendorId"] as? String ?? "",
                "productId": device["model_id"] as? String ?? device["productId"] as? String ?? "",
                "serialNumber": device["serial"] as? String ?? "",
                "speed": device["speed"] as? String ?? device["version"] as? String ?? "",
                "linkSpeed": device["speed"] as? String ?? "",  // Enhanced: "10 Gb/s" format
                "locationId": device["locationId"] as? String ?? "",  // Enhanced: "0x21310000"
                "powerAllocated": device["powerAllocated"] as? String ?? "",  // Enhanced: "4.48 W (896 mA)"
                "usbVersion": device["version"] as? String ?? "",  // Enhanced: "0x5603"
                "isRemovable": device["removable"] as? String == "1",
                "deviceType": deviceType,
                "connectionType": connectionType  // Enhanced: "Removable" or "Built-in"
            ]
        }
    }
    
    /// Determine USB device type from name and class
    private func determineUSBDeviceType(name: String, deviceClass: String) -> String {
        let lowercased = name.lowercased()
        
        if lowercased.contains("hub") { return "USB Hub" }
        if lowercased.contains("keyboard") { return "Keyboard" }
        if lowercased.contains("mouse") { return "Mouse" }
        if lowercased.contains("trackpad") || lowercased.contains("touchpad") { return "Trackpad" }
        if lowercased.contains("camera") || lowercased.contains("webcam") || lowercased.contains("facetime") { return "Camera" }
        if lowercased.contains("audio") || lowercased.contains("speaker") || lowercased.contains("headphone") || lowercased.contains("microphone") { return "Audio Device" }
        if lowercased.contains("storage") || lowercased.contains("disk") || lowercased.contains("drive") || lowercased.contains("flash") { return "Storage" }
        if lowercased.contains("printer") { return "Printer" }
        if lowercased.contains("scanner") { return "Scanner" }
        if lowercased.contains("bluetooth") { return "Bluetooth Adapter" }
        if lowercased.contains("ethernet") || lowercased.contains("network") { return "Network Adapter" }
        if lowercased.contains("wacom") || lowercased.contains("tablet") || lowercased.contains("huion") || lowercased.contains("xp-pen") { return "Graphics Tablet" }
        if lowercased.contains("controller") || lowercased.contains("gamepad") || lowercased.contains("joystick") { return "Game Controller" }
        if lowercased.contains("card reader") || lowercased.contains("sd card") { return "Card Reader" }
        
        // Check class codes
        switch deviceClass {
        case "8", "08": return "Storage"
        case "3", "03": return "HID Device"
        case "1", "01": return "Audio Device"
        case "14", "0e": return "Camera"
        case "7", "07": return "Printer"
        case "9", "09": return "USB Hub"
        default: return "USB Device"
        }
    }
    
    // MARK: - Input Devices
    
    private func collectInputDevices() async throws -> [String: Any] {
        // One enumeration of the HID registry, classified by what each device
        // declares itself to be. See collectHidDevices() for why this replaced four
        // separate ioreg/system_profiler scrapes.
        let hid = await collectHidDevices()

        let keyboards = hid.filter { $0.isKeyboard }.map { $0.asInputDevice(type: "Keyboard") }
        let mice = hid.filter { $0.isMouse }.map { $0.asInputDevice(type: "Mouse") }
        let trackpads = hid.filter { $0.isTrackpad }.map { $0.asTrackpad() }
        let tablets = hid.filter { $0.isGraphicsTablet }.map { $0.asGraphicsTablet() }

        return [
            "keyboards": dedupe(keyboards),
            "mice": dedupe(mice),
            "trackpads": dedupe(trackpads),
            "tablets": dedupe(tablets)
        ]
    }

    /// A device is enumerated once per HID collection it publishes, so the same
    /// keyboard can appear several times. Key on name plus vendor/product id.
    private func dedupe(_ devices: [[String: Any]]) -> [[String: Any]] {
        var seen = Set<String>()
        var unique: [[String: Any]] = []
        for device in devices {
            let key = [
                device["name"] as? String ?? "",
                device["vendorId"] as? String ?? "",
                device["productId"] as? String ?? ""
            ].joined(separator: "|")
            if seen.insert(key).inserted { unique.append(device) }
        }
        return unique
    }

    // MARK: - HID enumeration

    /// One HID device as the I/O registry describes it.
    ///
    /// Classification is by HID usage - what the device tells the OS it is - rather
    /// than by matching words in its product name. A keyboard is a keyboard because
    /// it publishes Generic Desktop / Keyboard, whatever it happens to be called.
    private struct HidDevice {
        let name: String
        let vendor: String
        let vendorId: String
        let productId: String
        /// Hardware serial where the device publishes one. A pen display is a tracked
        /// asset, so this is what lets one be identified rather than merely counted.
        let serialNumber: String
        let transport: String
        /// Every usage pair the device publishes, not only the primary one: a
        /// composite device puts its keyboard, pointer and digitizer collections on
        /// one node, and the primary pair names only the first of them.
        let usages: [(page: Int, usage: Int)]

        // HID usage tables: page 0x01 Generic Desktop, page 0x0D Digitizer.
        private func has(page: Int, _ usage: Int) -> Bool {
            usages.contains { $0.page == page && $0.usage == usage }
        }

        var isKeyboard: Bool { has(page: 0x01, 0x06) }
        var isMouse: Bool { has(page: 0x01, 0x02) && !isTrackpad }
        var isTrackpad: Bool { has(page: 0x0D, 0x05) }

        /// Pen and digitizer collections, plus the tablet vendors whose devices do
        /// not always publish a digitizer collection on the node ioreg reports.
        var isGraphicsTablet: Bool {
            if isTrackpad { return false }
            if has(page: 0x0D, 0x01) || has(page: 0x0D, 0x02) { return true }
            return PeripheralsModuleProcessor.tabletVendorIds.contains(vendorId.uppercased())
        }

        var isBuiltIn: Bool {
            // Apple's internal keyboard and trackpad hang off the SPI or FIFO
            // transports; anything on USB or Bluetooth is attached.
            ["SPI", "FIFO"].contains(transport.uppercased())
        }

        var connectionType: String {
            if isBuiltIn { return "Built-in" }
            if transport.uppercased() == "BLUETOOTH" { return "Bluetooth" }
            return transport
        }

        func asInputDevice(type: String) -> [String: Any] {
            [
                "name": name,
                "vendor": vendor,
                "vendorId": vendorId,
                "productId": productId,
                "serialNumber": serialNumber,
                "isBuiltIn": isBuiltIn,
                "connectionType": connectionType,
                "deviceType": type
            ]
        }

        func asTrackpad() -> [String: Any] {
            var device = asInputDevice(type: "Trackpad")
            device["supportsForcTouch"] = name.lowercased().contains("force touch")
                || name.lowercased().contains("magic trackpad 2")
            return device
        }

        func asGraphicsTablet() -> [String: Any] {
            // What this entry describes is the pen digitizer, whether or not the same
            // chassis also contains a panel. A pen display's screen is a display, and
            // the hardware module already enumerates it from EDID with its real model
            // name and its own serial. Each module reports what it actually collected,
            // so this one does not infer a screen it never looked at.
            var device = asInputDevice(type: "Graphics Tablet")
            device["tabletType"] = "Pen Input"
            return device
        }
    }

    /// USB vendor ids of the graphics-tablet makers we deploy, matching the Windows
    /// client's table.
    private static let tabletVendorIds: Set<String> = ["056A", "256C", "28BD", "5543"]

    /// Enumerate HID devices from the I/O registry.
    ///
    /// This replaced four separate scrapes, three of which could not work:
    /// `ioreg -r -c IOHIDKeyboard` and `-c IOHIDPointing` name legacy IOKit classes,
    /// and the awk only emitted a record when `IOClass` was exactly that string -
    /// which it never is, because the concrete class is always a subclass
    /// (`AppleUserHIDKeyboard` and friends). Both returned nothing on every machine
    /// in the fleet. Trackpads were grepped out of `system_profiler SPBluetoothDataType
    /// SPUSBDataType`, which sees an external Magic Trackpad but never a built-in one.
    ///
    /// `ioreg -a` emits a plist, so this parses a documented format instead of
    /// pattern-matching indented text.
    private func collectHidDevices() async -> [HidDevice] {
        let output: String
        do {
            output = try await BashService.execute("ioreg -a -r -c IOHIDDevice 2>/dev/null")
        } catch {
            ConsoleFormatter.writeWarning("Could not enumerate HID devices: \(error)")
            return []
        }

        guard let data = output.data(using: .utf8), !data.isEmpty else { return [] }

        let parsed = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)
        guard let nodes = parsed as? [[String: Any]] else {
            ConsoleFormatter.writeWarning("HID registry output was not a plist array")
            return []
        }

        return nodes.compactMap { node in
            // A node with no product name is a transport or container, not a device.
            guard let name = (node["Product"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !name.isEmpty else { return nil }

            var usages: [(page: Int, usage: Int)] = []
            if let pairs = node["DeviceUsagePairs"] as? [[String: Any]] {
                for pair in pairs {
                    guard let page = (pair["DeviceUsagePage"] as? NSNumber)?.intValue,
                          let usage = (pair["DeviceUsage"] as? NSNumber)?.intValue else { continue }
                    usages.append((page: page, usage: usage))
                }
            }
            if let page = (node["PrimaryUsagePage"] as? NSNumber)?.intValue,
               let usage = (node["PrimaryUsage"] as? NSNumber)?.intValue,
               !usages.contains(where: { $0.page == page && $0.usage == usage }) {
                usages.append((page: page, usage: usage))
            }
            if usages.isEmpty { return nil }

            // Real hardware always arrives through a transport driver that stamps
            // the node (USB, Bluetooth, SPI, FIFO). Virtual HID devices - the Touch
            // Bar's keyboard shim, Karabiner's DriverKit keyboard - report Transport
            // "Virtual" or nothing at all, and would otherwise be counted as
            // attached keyboards.
            let transport = ((node["Transport"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if transport.isEmpty || transport.uppercased() == "VIRTUAL" { return nil }

            return HidDevice(
                name: name,
                vendor: (node["Manufacturer"] as? String) ?? "",
                vendorId: Self.hexId(node["VendorID"]),
                productId: Self.hexId(node["ProductID"]),
                serialNumber: ((node["SerialNumber"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines),
                transport: transport,
                usages: usages
            )
        }
    }

    /// ioreg reports vendor and product ids as decimal integers; every other surface
    /// in ReportMate carries them as four-digit hex, as they are written on the
    /// device and in the Windows payload.
    private static func hexId(_ value: Any?) -> String {
        guard let number = value as? NSNumber else { return "" }
        return String(format: "%04X", number.intValue)
    }
    
    
    // MARK: - Audio Devices
    
    private func collectAudioDevices() async throws -> [[String: Any]] {
        let bashScript = """
            echo "["
            first=true
            
            system_profiler SPAudioDataType 2>/dev/null | awk '
            BEGIN { in_device=0; name=""; manufacturer=""; type=""; first=1 }
            /^[[:space:]]+[A-Za-z].*:$/ && !/Audio:/ && !/Devices:/ {
                if (in_device && name != "") {
                    if (!first) printf ","
                    printf "{\\"name\\": \\"%s\\", \\"manufacturer\\": \\"%s\\", \\"type\\": \\"%s\\"}", name, manufacturer, type
                    first = 0
                }
                gsub(/^[[:space:]]+/, "")
                gsub(/:$/, "")
                name = $0
                type = "Output"
                manufacturer = ""
                in_device = 1
            }
            /Default Output Device:.*Yes/ { type = "Default Output" }
            /Default Input Device:.*Yes/ { type = "Default Input" }
            /Manufacturer:/ { gsub(/.*Manufacturer:[[:space:]]*/, ""); manufacturer = $0 }
            END {
                if (in_device && name != "") {
                    if (!first) printf ","
                    printf "{\\"name\\": \\"%s\\", \\"manufacturer\\": \\"%s\\", \\"type\\": \\"%s\\"}", name, manufacturer, type
                }
            }
            '
            
            echo "]"
            """
        
        let result = try await executeWithFallback(osquery: nil, bash: bashScript)
        
        var devices: [[String: Any]] = []
        if let items = result["items"] as? [[String: Any]] {
            devices = items
        }
        
        return devices.map { device in
            let name = device["name"] as? String ?? "Audio Device"
            let deviceType = device["type"] as? String ?? "Unknown"
            let isDefault = deviceType.contains("Default")
            let isInput = deviceType.contains("Input")
            let isBuiltIn = name.lowercased().contains("built-in") || name.lowercased().contains("macbook") || name.lowercased().contains("mac mini")
            
            return [
                "name": name,
                "manufacturer": device["manufacturer"] as? String ?? "",
                "type": isInput ? "Input" : "Output",
                "isDefault": isDefault,
                "isInput": isInput,
                "isOutput": !isInput,
                "isBuiltIn": isBuiltIn,
                "connectionType": isBuiltIn ? "Built-in" : "External",
                "deviceType": "Audio Device"
            ]
        }
    }
    
    // MARK: - Bluetooth Devices
    
    private func collectBluetoothDevices() async throws -> [[String: Any]] {
        let bashScript = """
            echo "["
            
            bt_info=$(system_profiler SPBluetoothDataType 2>/dev/null || echo "")
            
            if [ -n "$bt_info" ]; then
                echo "$bt_info" | awk '
                BEGIN { first=1; in_device=0; name=""; addr=""; connected="false"; type="" }
                /Devices \\(Paired\\):/ || /Connected:/ { in_device=1 }
                /^[[:space:]]+[A-Za-z].*:$/ && in_device {
                    if (name != "" && addr != "") {
                        if (!first) printf ","
                        printf "{\\"name\\": \\"%s\\", \\"address\\": \\"%s\\", \\"connected\\": %s, \\"type\\": \\"%s\\"}", name, addr, connected, type
                        first = 0
                    }
                    gsub(/^[[:space:]]+/, "")
                    gsub(/:$/, "")
                    name = $0
                    addr = ""
                    connected = "false"
                    type = ""
                }
                /Address:/ && in_device { gsub(/.*Address:[[:space:]]*/, ""); addr = $0 }
                /Connected:/ && in_device && !/Devices/ {
                    gsub(/.*Connected:[[:space:]]*/, "")
                    if ($0 == "Yes") connected = "true"
                }
                /Minor Type:/ && in_device { gsub(/.*Minor Type:[[:space:]]*/, ""); type = $0 }
                END {
                    if (name != "" && addr != "") {
                        if (!first) printf ","
                        printf "{\\"name\\": \\"%s\\", \\"address\\": \\"%s\\", \\"connected\\": %s, \\"type\\": \\"%s\\"}", name, addr, connected, type
                    }
                }
                '
            fi
            
            echo "]"
            """
        
        let result = try await executeWithFallback(osquery: nil, bash: bashScript)
        
        var devices: [[String: Any]] = []
        if let items = result["items"] as? [[String: Any]] {
            devices = items
        }
        
        return devices.map { device in
            let name = device["name"] as? String ?? "Bluetooth Device"
            let minorType = device["type"] as? String ?? ""
            let deviceCategory = determineBluetoothCategory(name: name, minorType: minorType)
            
            return [
                "name": name,
                "address": device["address"] as? String ?? "",
                "isConnected": device["connected"] as? Bool ?? false,
                "isPaired": true,
                "deviceType": minorType,
                "deviceCategory": deviceCategory,
                "isAppleDevice": name.lowercased().contains("apple") || name.lowercased().contains("airpods") || name.lowercased().contains("magic")
            ]
        }
    }
    
    private func determineBluetoothCategory(name: String, minorType: String) -> String {
        let lowercased = name.lowercased()
        
        if lowercased.contains("airpods") || lowercased.contains("headphone") || lowercased.contains("earbuds") || lowercased.contains("beats") { return "Headphones" }
        if lowercased.contains("keyboard") || minorType.lowercased().contains("keyboard") { return "Keyboard" }
        if lowercased.contains("mouse") || lowercased.contains("magic mouse") { return "Mouse" }
        if lowercased.contains("trackpad") || lowercased.contains("magic trackpad") { return "Trackpad" }
        if lowercased.contains("speaker") || lowercased.contains("homepod") { return "Speaker" }
        if lowercased.contains("watch") { return "Watch" }
        if lowercased.contains("pencil") { return "Stylus" }
        if lowercased.contains("controller") || lowercased.contains("gamepad") { return "Game Controller" }
        if lowercased.contains("phone") || lowercased.contains("iphone") { return "Phone" }
        if lowercased.contains("ipad") { return "Tablet" }
        
        return "Other"
    }
    
    // MARK: - Camera Devices
    
    private func collectCameraDevices() async throws -> [[String: Any]] {
        let bashScript = """
            echo "["
            
            system_profiler SPCameraDataType 2>/dev/null | awk '
            BEGIN { first=1; name=""; model_id="" }
            /^[[:space:]]+[A-Za-z].*:$/ {
                if (name != "") {
                    if (!first) printf ","
                    printf "{\\"name\\": \\"%s\\", \\"modelId\\": \\"%s\\"}", name, model_id
                    first = 0
                }
                gsub(/^[[:space:]]+/, "")
                gsub(/:$/, "")
                name = $0
                model_id = ""
            }
            /Model ID:/ { gsub(/.*Model ID:[[:space:]]*/, ""); model_id = $0 }
            END {
                if (name != "") {
                    if (!first) printf ","
                    printf "{\\"name\\": \\"%s\\", \\"modelId\\": \\"%s\\"}", name, model_id
                }
            }
            '
            
            echo "]"
            """
        
        let result = try await executeWithFallback(osquery: nil, bash: bashScript)
        
        var cameras: [[String: Any]] = []
        if let items = result["items"] as? [[String: Any]] {
            cameras = items
        }
        
        return cameras.map { camera in
            let name = camera["name"] as? String ?? "Camera"
            let isBuiltIn = name.lowercased().contains("facetime") || name.lowercased().contains("isight") || name.lowercased().contains("built-in")
            
            return [
                "name": name,
                "modelId": camera["modelId"] as? String ?? "",
                "isBuiltIn": isBuiltIn,
                "connectionType": isBuiltIn ? "Built-in" : "USB",
                "deviceType": "Camera"
            ]
        }
    }
    
    // MARK: - Thunderbolt Devices
    
    private func collectThunderboltDevices() async throws -> [[String: Any]] {
        let bashScript = """
            echo "["
            
            system_profiler SPThunderboltDataType 2>/dev/null | awk '
            BEGIN { first=1; name=""; vendor=""; device_id=""; uid="" }
            /^[[:space:]]+[A-Za-z].*:$/ && !/Thunderbolt Bus/ {
                if (name != "") {
                    if (!first) printf ","
                    printf "{\\"name\\": \\"%s\\", \\"vendor\\": \\"%s\\", \\"deviceId\\": \\"%s\\", \\"uid\\": \\"%s\\"}", name, vendor, device_id, uid
                    first = 0
                }
                gsub(/^[[:space:]]+/, "")
                gsub(/:$/, "")
                name = $0
                vendor = ""; device_id = ""; uid = ""
            }
            /Vendor Name:/ { gsub(/.*Vendor Name:[[:space:]]*/, ""); vendor = $0 }
            /Device ID:/ { gsub(/.*Device ID:[[:space:]]*/, ""); device_id = $0 }
            /UID:/ { gsub(/.*UID:[[:space:]]*/, ""); uid = $0 }
            END {
                if (name != "") {
                    if (!first) printf ","
                    printf "{\\"name\\": \\"%s\\", \\"vendor\\": \\"%s\\", \\"deviceId\\": \\"%s\\", \\"uid\\": \\"%s\\"}", name, vendor, device_id, uid
                }
            }
            '
            
            echo "]"
            """
        
        let result = try await executeWithFallback(osquery: nil, bash: bashScript)
        
        var devices: [[String: Any]] = []
        if let items = result["items"] as? [[String: Any]] {
            devices = items
        }
        
        return devices.map { device in
            let name = device["name"] as? String ?? "Thunderbolt Device"
            
            var deviceType = "Thunderbolt Device"
            let lowercased = name.lowercased()
            if lowercased.contains("dock") || lowercased.contains("docking") { deviceType = "Thunderbolt Dock" }
            else if lowercased.contains("display") || lowercased.contains("monitor") { deviceType = "Thunderbolt Display" }
            else if lowercased.contains("storage") || lowercased.contains("disk") || lowercased.contains("drive") || lowercased.contains("ssd") { deviceType = "Thunderbolt Storage" }
            else if lowercased.contains("hub") { deviceType = "Thunderbolt Hub" }
            else if lowercased.contains("egpu") || lowercased.contains("graphics") { deviceType = "eGPU" }
            
            return [
                "name": name,
                "vendor": device["vendor"] as? String ?? "",
                "deviceId": device["deviceId"] as? String ?? "",
                "uid": device["uid"] as? String ?? "",
                "deviceType": deviceType,
                "connectionType": "Thunderbolt"
            ]
        }
    }
    
    // MARK: - External Storage
    
    private func collectExternalStorage() async throws -> [[String: Any]] {
        // Use simple df + diskutil approach - execute from Swift directly
        let dfOutput = try await BashService.execute("df -H | grep '^/dev/disk' | awk '{print $1}' | sort -u")
        let devices = dfOutput.split(separator: "\n").map(String.init)
        
        var storageDevices: [[String: Any]] = []
        
        for device in devices {
            let trimmedDevice = device.trimmingCharacters(in: .whitespaces)
            guard !trimmedDevice.isEmpty else { continue }
            
            // Get detailed info for each device
            let infoCmd = "diskutil info '\(trimmedDevice)'"
            if let infoOutput = try? await BashService.execute(infoCmd) {
                var volumeName = ""
                var mountPoint = ""
                var fileSystem = ""
                var diskSize = ""
                var deviceProtocol = ""
                
                // Parse the output line by line
                for line in infoOutput.split(separator: "\n") {
                    let lineStr = String(line).trimmingCharacters(in: .whitespaces)
                    
                    if lineStr.hasPrefix("Volume Name:") {
                        volumeName = lineStr.replacingOccurrences(of: "Volume Name:", with: "").trimmingCharacters(in: .whitespaces)
                    } else if lineStr.hasPrefix("Mount Point:") {
                        mountPoint = lineStr.replacingOccurrences(of: "Mount Point:", with: "").trimmingCharacters(in: .whitespaces)
                    } else if lineStr.hasPrefix("Type (Bundle):") {
                        fileSystem = lineStr.replacingOccurrences(of: "Type (Bundle):", with: "").trimmingCharacters(in: .whitespaces)
                    } else if lineStr.hasPrefix("Disk Size:") {
                        let sizeStr = lineStr.replacingOccurrences(of: "Disk Size:", with: "").trimmingCharacters(in: .whitespaces)
                        // Extract just "2.0 TB" part
                        if let match = sizeStr.range(of: "^[0-9.]+ [KMGT]B", options: .regularExpression) {
                            diskSize = String(sizeStr[match])
                        }
                    } else if lineStr.hasPrefix("Protocol:") {
                        deviceProtocol = lineStr.replacingOccurrences(of: "Protocol:", with: "").trimmingCharacters(in: .whitespaces)
                    }
                }
                
                // Use volume name or fallback
                if volumeName.isEmpty || volumeName == "Not applicable" {
                    volumeName = "External Storage"
                }
                
                // ONLY include actual external devices - skip internal Apple Fabric drives
                let isExternal = !deviceProtocol.isEmpty && 
                                 !deviceProtocol.lowercased().contains("apple fabric") &&
                                 !deviceProtocol.lowercased().contains("internal")
                
                if isExternal {
                    storageDevices.append([
                        "name": volumeName,
                        "device": trimmedDevice,
                        "mountPoint": mountPoint,
                        "fileSystem": fileSystem,
                        "size": diskSize,
                        "protocol": deviceProtocol
                    ])
                }
            }
        }
        
        return storageDevices.map { device in
            let deviceProtocol = device["protocol"] as? String ?? ""
            
            var storageType = "External Storage"
            if deviceProtocol.lowercased().contains("usb") { storageType = "USB Drive" }
            else if deviceProtocol.lowercased().contains("thunderbolt") { storageType = "Thunderbolt Storage" }
            else if (device["name"] as? String ?? "").lowercased().contains("sd") { storageType = "SD Card" }
            
            return [
                "name": device["name"] as? String ?? "External Storage",
                "devicePath": device["device"] as? String ?? "",
                "mountPoint": device["mountPoint"] as? String ?? "",
                "fileSystem": device["fileSystem"] as? String ?? "",
                "totalSize": device["size"] as? String ?? "",
                "protocol": deviceProtocol,
                "storageType": storageType,
                "deviceType": "External Storage"
            ]
        }
    }
    
    // MARK: - Printers (HIGHEST PRIORITY)
    
    private func collectPrinters() async throws -> [[String: Any]] {
        // Use system_profiler with jq for comprehensive printer data (NO PYTHON - see CLAUDE.md)
        let bashScript = """
            system_profiler SPPrintersDataType -json 2>/dev/null | jq '[.SPPrintersDataType[]? | {
                name: (._name // "Unknown"),
                status: (.status // "Unknown"),
                uri: (.uri // ""),
                ppd: (.ppd // ""),
                ppdFileVersion: (.ppdfileversion // ""),
                driverVersion: (.driverversion // ""),
                postScriptVersion: (.psversion // ""),
                cupsVersion: (.cupsversion // ""),
                isDefault: ((.default // "no") | ascii_downcase == "yes"),
                isShared: ((.shared // "no") | ascii_downcase == "yes"),
                printerCommands: (.printercommands // ""),
                scanningSupport: (."Scanning support" // "No"),
                faxSupport: (."Fax Support" // "No"),
                dateAdded: (.addeddate // ""),
                cupsFilters: [."cups filters"[]? | {
                    name: (._name // ""),
                    path: (."filter path" // ""),
                    permissions: (."filter permissions" // ""),
                    version: (."filter version" // "")
                }]
            }]'
            """
        
        let result = try await executeWithFallback(osquery: nil, bash: bashScript)
        
        var printers: [[String: Any]] = []
        if let items = result["items"] as? [[String: Any]] {
            printers = items
        } else if let output = result["output"] as? String,
                  let data = output.data(using: .utf8),
                  let jsonArray = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
            printers = jsonArray
        }
        
        // Fallback to lpstat if system_profiler fails
        if printers.isEmpty {
            printers = try await collectPrintersWithLpstat()
        }
        
        return printers.map { printer in
            let name = printer["name"] as? String ?? "Unknown Printer"
            let uri = printer["uri"] as? String ?? ""
            let ppd = printer["ppd"] as? String ?? ""
            
            // Determine connection type from URI
            var connectionType = "Unknown"
            if uri.contains("usb:") { connectionType = "USB" }
            else if uri.contains("ipp:") || uri.contains("ipps:") { connectionType = "Network (IPP)" }
            else if uri.contains("socket:") { connectionType = "Network (Socket)" }
            else if uri.contains("lpd:") { connectionType = "Network (LPD)" }
            else if uri.contains("smb:") { connectionType = "Network (SMB)" }
            else if uri.contains("dnssd:") { connectionType = "Network (Bonjour)" }
            
            // Find and parse PPD file for manufacturer and model
            var manufacturer = ""
            var model = ""
            if !ppd.isEmpty {
                // PPD files are in /Library/Printers/PPDs/Contents/Resources/
                let ppdBasePath = "/Library/Printers/PPDs/Contents/Resources/"
                
                // Try to find PPD file (may have no extension, .ppd, or .gz)
                var ppdFilePath = ""
                let fileManager = FileManager.default
                
                // Try exact match first (no extension)
                let exactPath = ppdBasePath + ppd
                if fileManager.fileExists(atPath: exactPath) {
                    ppdFilePath = exactPath
                } else {
                    // Try with .ppd extension
                    let ppdPath = ppdBasePath + ppd + ".ppd"
                    if fileManager.fileExists(atPath: ppdPath) {
                        ppdFilePath = ppdPath
                    } else {
                        // Try with .gz extension
                        let gzPath = ppdBasePath + ppd + ".gz"
                        if fileManager.fileExists(atPath: gzPath) {
                            ppdFilePath = gzPath
                        }
                    }
                }
                
                // Parse PPD file if found
                if !ppdFilePath.isEmpty {
                    do {
                        let ppdContent = try Self.readPPDContent(atPath: ppdFilePath)
                        
                        // Extract *Manufacturer: "VALUE"
                        if let manufacturerMatch = ppdContent.range(of: #"\*Manufacturer:\s*"([^"]+)""#, options: .regularExpression) {
                            let matchString = String(ppdContent[manufacturerMatch])
                            if let valueMatch = matchString.range(of: #""([^"]+)""#, options: .regularExpression) {
                                manufacturer = String(matchString[valueMatch]).replacingOccurrences(of: "\"", with: "")
                            }
                        }
                        
                        // Extract *ModelName: "VALUE"
                        if let modelMatch = ppdContent.range(of: #"\*ModelName:\s*"([^"]+)""#, options: .regularExpression) {
                            let matchString = String(ppdContent[modelMatch])
                            if let valueMatch = matchString.range(of: #""([^"]+)""#, options: .regularExpression) {
                                model = String(matchString[valueMatch]).replacingOccurrences(of: "\"", with: "")
                                
                                // Remove manufacturer prefix from model if present
                                if !manufacturer.isEmpty && model.lowercased().hasPrefix(manufacturer.lowercased()) {
                                    // Remove manufacturer name and any following whitespace
                                    let prefixLength = manufacturer.count
                                    if model.count > prefixLength {
                                        model = String(model.dropFirst(prefixLength)).trimmingCharacters(in: .whitespaces)
                                    }
                                }
                            }
                        }
                    } catch {
                        print("[WARNING] Failed to read PPD file at \(ppdFilePath): \(error)")
                    }
                }
            }
            
            // Generate identifier from URI hash (for unique identification)
            let identifier = uri.isEmpty ? "" : String(format: "%08X", uri.hashValue & 0xFFFFFFFF)
            
            // Parse status
            let statusStr = printer["status"] as? String ?? "Idle"
            
            return [
                "name": name,
                "displayName": name,
                "uri": uri,
                "connectionType": connectionType,
                "status": statusStr.capitalized,
                "manufacturer": manufacturer,
                "model": model,
                "identifier": identifier,
                "ppd": ppd,
                "ppdFileVersion": printer["ppdFileVersion"] as? String ?? "",
                "driverVersion": printer["driverVersion"] as? String ?? "",
                "postScriptVersion": printer["postScriptVersion"] as? String ?? "",
                "cupsVersion": printer["cupsVersion"] as? String ?? "",
                "printerCommands": printer["printerCommands"] as? String ?? "",
                "scanningSupport": printer["scanningSupport"] as? String ?? "",
                "faxSupport": printer["faxSupport"] as? String ?? "",
                "dateAdded": printer["dateAdded"] as? String ?? "",
                "cupsFilters": printer["cupsFilters"] as? [[String: Any]] ?? []
            ]
        }
    }
    
    // Fallback method using lpstat for basic printer info
    private func collectPrintersWithLpstat() async throws -> [[String: Any]] {
        let bashScript = """
            echo "["
            first=true
            
            # Get default printer
            default_printer=$(lpstat -d 2>/dev/null | awk '{print $NF}' || echo "")
            
            # Process each printer
            lpstat -v 2>/dev/null | while IFS=: read -r device_part uri_part; do
                # Extract printer name (remove "device for " prefix)
                printer_name=$(echo "$device_part" | sed 's/^device for //')
                # Extract URI (trim whitespace)
                printer_uri=$(echo "$uri_part" | sed 's/^[[:space:]]*//')
                
                [ -z "$printer_name" ] && continue
                
                # Check if default
                is_default="false"
                [ "$printer_name" = "$default_printer" ] && is_default="true"
                
                # Get lpoptions details
                lp_info=$(lpoptions -p "$printer_name" 2>/dev/null || echo "")
                
                # Extract make and model
                make_model=$(echo "$lp_info" | grep -o "printer-make-and-model='[^']*'" | sed "s/printer-make-and-model='//;s/'$//")
                [ -z "$make_model" ] && make_model="Unknown"
                
                # Output JSON
                [ "$first" = false ] && echo ","
                cat <<-EOF
            {
              "name": "$printer_name",
              "uri": "$printer_uri",
              "isDefault": $is_default,
              "ppd": "$make_model"
            }
            EOF
                first=false
            done
            
            echo "]"
            """
        
        let result = try await executeWithFallback(osquery: nil, bash: bashScript)
        
        var printers: [[String: Any]] = []
        if let items = result["items"] as? [[String: Any]] {
            printers = items
        }
        
        return printers
    }
    
    // MARK: - Scanners
    
    private func collectScanners() async throws -> [[String: Any]] {
        let bashScript = """
            echo "["
            first=true
            
            # Look for scanners in USB devices
            system_profiler SPUSBDataType 2>/dev/null | awk '
            BEGIN { in_device=0; name=""; manufacturer="" }
            /^[[:space:]]+[A-Za-z].*:$/ {
                if (in_device && name != "" && (tolower(name) ~ /scan|mfp|multifunction/)) {
                    if (first != 1) printf ","
                    printf "{\\"name\\": \\"%s\\", \\"manufacturer\\": \\"%s\\", \\"connectionType\\": \\"USB\\"}", name, manufacturer
                    first = 0
                }
                gsub(/^[[:space:]]+/, "")
                gsub(/:$/, "")
                name = $0
                manufacturer = ""
                in_device = 1
            }
            /Manufacturer:/ {
                gsub(/.*Manufacturer:[[:space:]]*/, "")
                manufacturer = $0
            }
            END {
                if (in_device && name != "" && (tolower(name) ~ /scan|mfp|multifunction/)) {
                    if (first != 1) printf ","
                    printf "{\\"name\\": \\"%s\\", \\"manufacturer\\": \\"%s\\", \\"connectionType\\": \\"USB\\"}", name, manufacturer
                }
            }
            '
            
            echo "]"
            """
        
        let result = try await executeWithFallback(osquery: nil, bash: bashScript)
        
        var scanners: [[String: Any]] = []
        if let items = result["items"] as? [[String: Any]] {
            scanners = items
        }
        
        return scanners.map { scanner in
            return [
                "name": scanner["name"] as? String ?? "Scanner",
                "manufacturer": scanner["manufacturer"] as? String ?? "",
                "connectionType": scanner["connectionType"] as? String ?? "Unknown",
                "status": "Available",
                "scannerType": "Scanner",
                "deviceType": "Scanner"
            ]
        }
    }
    
    // MARK: - Serial Ports
    
    private func collectSerialPorts() async throws -> [[String: Any]] {
        // Simple approach without quote escaping
        let bashScript = """
            ls /dev/cu.* 2>/dev/null | grep -v -E '(cu\\.MALS|cu\\.SOC)' | awk '
            BEGIN { first=1; print "[" }
            {
                port = $0
                
                port_type = "Serial Port"
                if (port ~ /cu\\.Bluetooth/) port_type = "Bluetooth"
                else if (port ~ /cu\\.usbserial/) port_type = "USB Serial"
                else if (port ~ /cu\\.usbmodem/) port_type = "USB Modem"
                else if (port ~ /cu\\.debug/) port_type = "Debug"
                
                name = port
                gsub(/.*\\/cu\\./, "", name)
                
                if (!first) printf ","
                printf "{\\"name\\": \\"%s\\", \\"device\\": \\"%s\\", \\"portType\\": \\"%s\\"}", name, port, port_type
                first = 0
            }
            END { print "]" }
            '
            """
        
        let result = try await executeWithFallback(osquery: nil, bash: bashScript)
        
        var ports: [[String: Any]] = []
        if let items = result["items"] as? [[String: Any]] {
            ports = items
        }
        
        return ports.map { port in
            let portType = port["portType"] as? String ?? "Serial Port"
            let connectionType = portType.contains("USB") ? "USB" : (portType.contains("Bluetooth") ? "Bluetooth" : "Serial")
            
            return [
                "name": port["name"] as? String ?? "Serial Port",
                "device": port["device"] as? String ?? "",
                "portType": portType,
                "connectionType": connectionType,
                "deviceType": "Serial Port"
            ]
        }
    }
}
