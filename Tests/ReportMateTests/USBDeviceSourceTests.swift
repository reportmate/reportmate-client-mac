import Foundation
import XCTest
@testable import ReportMate

final class USBDeviceSourceTests: XCTestCase {
    private let host = """
        {"SPUSBHostDataType": [{"_name": "USB 3.1 Bus", "_items": [
          {"_name": "Hub", "USBDeviceKeyVendorID": "0x05ac", "USBKeyHardwareType": "Removable", "_items": [
            {"_name": "Disk", "USBDeviceKeyVendorID": "0x0634", "USBDeviceKeyProductID": "0x5603",
             "USBDeviceKeyVendorName": "Maker", "USBDeviceKeySerialNumber": "TEST-SERIAL",
             "USBDeviceKeyLinkSpeed": "10 Gb/s", "USBKeyHardwareType": "Removable"}]}]}],
         "SPUSBDataType": []}
        """

    private let legacy = """
        {"SPUSBDataType": [{"_name": "USB31Bus", "_items": [
          {"_name": "Keyboard", "vendor_id": "apple_vendor_id", "product_id": "0x026c",
           "manufacturer": "Maker", "serial_num": "TEST-SERIAL", "device_speed": "full_speed"}]}]}
        """

    func testNewDataTypeWithNestedDevices() {
        let devices = USBDeviceSource.parse(systemProfilerJSON: host)
        XCTAssertEqual(devices.compactMap { $0["name"] as? String }, ["Hub", "Disk"])
        XCTAssertEqual(devices[1]["vendorId"] as? String, "0634")
        XCTAssertEqual(devices[1]["productId"] as? String, "5603")
        XCTAssertEqual(devices[1]["serial"] as? String, "TEST-SERIAL")
        XCTAssertEqual(devices[1]["removable"] as? String, "1")
    }

    func testOlderDataType() {
        let devices = USBDeviceSource.parse(systemProfilerJSON: legacy)
        XCTAssertEqual(devices.first?["vendorId"] as? String, "05ac")
        XCTAssertEqual(devices.first?["speed"] as? String, "full_speed")
    }

    func testSourceIsReported() async {
        let osquery = await USBDeviceSource.collect(
            osquery: { [["model": "Only device"]] }, systemProfiler: { self.host })
        XCTAssertEqual(osquery.devices.count, 1)
        XCTAssertEqual(osquery.source, "osquery usb_devices")

        let failed = await USBDeviceSource.collect(
            osquery: { throw OSQueryError.executionFailed("x") }, systemProfiler: { self.host })
        XCTAssertEqual(failed.devices.count, 2)
        XCTAssertEqual(failed.source, "system_profiler SPUSBHostDataType")

        let older = await USBDeviceSource.collect(osquery: { [] }, systemProfiler: { self.legacy })
        XCTAssertEqual(older.source, "system_profiler SPUSBDataType")

        let none = await USBDeviceSource.collect(osquery: { [] }, systemProfiler: { "{}" })
        XCTAssertTrue(none.devices.isEmpty)
        XCTAssertEqual(none.source, "neither osquery nor system_profiler")
    }
}
