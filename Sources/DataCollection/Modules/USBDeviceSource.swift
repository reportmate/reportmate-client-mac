import Foundation

/// Where the USB device list comes from: osquery's usb_devices table, or
/// system_profiler's JSON when that gives nothing.
enum USBDeviceSource {

    /// macOS 26 and later list USB under SPUSBHostDataType and leave
    /// SPUSBDataType empty; earlier releases know only the latter.
    static let systemProfilerCommand = "system_profiler -json SPUSBHostDataType SPUSBDataType 2>/dev/null"

    static func collect(
        osquery: () async throws -> [[String: Any]],
        systemProfiler: () async throws -> String
    ) async -> (devices: [[String: Any]], source: String) {
        if let rows = try? await osquery(), !rows.isEmpty {
            return (rows, "osquery usb_devices")
        }
        if let json = try? await systemProfiler() {
            for dataType in dataTypes {
                let devices = parse(systemProfilerJSON: json, dataType: dataType)
                if !devices.isEmpty { return (devices, "system_profiler \(dataType)") }
            }
        }
        return ([], "neither osquery nor system_profiler")
    }

    private static let dataTypes = ["SPUSBHostDataType", "SPUSBDataType"]

    /// The devices in the first data type that lists any.
    static func parse(systemProfilerJSON json: String) -> [[String: Any]] {
        dataTypes.lazy
            .map { parse(systemProfilerJSON: json, dataType: $0) }
            .first { !$0.isEmpty } ?? []
    }

    /// Every device below the buses, hubs and what hangs off them included, in
    /// the shape the osquery rows are mapped from.
    static func parse(systemProfilerJSON json: String, dataType: String) -> [[String: Any]] {
        guard let root = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any],
              let buses = root[dataType] as? [[String: Any]] else { return [] }
        var devices: [[String: Any]] = []
        for bus in buses {
            append(childrenOf: bus, to: &devices)
        }
        return devices
    }

    private static func append(childrenOf node: [String: Any], to devices: inout [[String: Any]]) {
        for child in node["_items"] as? [[String: Any]] ?? [] {
            devices.append(device(from: child))
            append(childrenOf: child, to: &devices)
        }
    }

    private static func device(from node: [String: Any]) -> [String: Any] {
        func text(_ keys: String...) -> String? {
            keys.lazy.compactMap { node[$0] as? String }.first
        }
        var device: [String: Any] = ["name": text("_name") ?? "Unknown USB Device"]
        device["vendor"] = text("USBDeviceKeyVendorName", "manufacturer")
        device["vendorId"] = text("USBDeviceKeyVendorID", "vendor_id").map(hexId)
        device["productId"] = text("USBDeviceKeyProductID", "product_id").map(hexId)
        device["serial"] = text("USBDeviceKeySerialNumber", "serial_num")
        device["speed"] = text("USBDeviceKeyLinkSpeed", "device_speed")
        device["locationId"] = text("USBKeyLocationID", "location_id")
        device["powerAllocated"] = text("USBDeviceKeyPowerAllocation", "bus_power_used")
        device["version"] = text("USBDeviceKeyProductVersion", "bcd_device")
        if let hardwareType = text("USBKeyHardwareType") {
            device["connectionType"] = hardwareType
            device["removable"] = hardwareType == "Removable" ? "1" : "0"
        }
        return device
    }

    /// "0x05ac (Apple Inc.)" as "05ac", the form osquery reports. Older
    /// releases name Apple's own id `apple_vendor_id`.
    private static func hexId(_ value: String) -> String {
        if value == "apple_vendor_id" { return "05ac" }
        let first = value.split(separator: " ").first.map(String.init) ?? value
        return first.hasPrefix("0x") ? String(first.dropFirst(2)) : first
    }
}
