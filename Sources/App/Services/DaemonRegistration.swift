//
//  DaemonRegistration.swift
//
//  Registers the app's LaunchDaemons with SMAppService. Their plists live in
//  Contents/Library/LaunchDaemons and name the app's own executable through
//  BundleProgram, so launchd attributes the bundled jobs to the app. Registering a daemon needs root; the
//  package's postinstall runs `managedreportsrunner --register-daemons`.
//
//  A daemon registered this way also needs approval, which a managed
//  login-items (service management) profile for com.github.reportmate grants
//  silently. Without one it waits in System Settings > General > Login Items
//  & Extensions and does not run.
//

import Foundation
import ReportMateXPC
import ServiceManagement

enum DaemonRegistration {
    /// Registers every daemon afresh. A daemon that reports any registration
    /// is unregistered first and registered again, because the status cannot be
    /// trusted on an upgrade: a job of the same label loaded from
    /// /Library/LaunchDaemons by an earlier release reads as `.enabled`, and once
    /// the postinstall boots that copy out nothing would be loaded at all.
    /// Re-registering also makes launchd load the plists the new bundle carries.
    /// Returns false when a daemon could not be enabled or needs approval.
    static func registerAll(
        plistNames: [String] = kReportMateDaemonPlistNames,
        attempts: Int = 15,
        delay: TimeInterval = 1
    ) -> Bool {
        guard getuid() == 0 else {
            fputs("ERROR: --register-daemons must run as root\n", stderr)
            return false
        }
        // Refresh all registrations before retrying any of them. launchd may
        // still be tearing down a job for a short time after unregister returns.
        for name in plistNames {
            let service = SMAppService.daemon(plistName: name)
            if service.status != .notRegistered, service.status != .notFound {
                print("\(name): was \(describe(service.status)), re-registering")
                if let error = unregister(service) {
                    print("\(name): unregister before re-register reported \(describe(error)) (status: \(describe(service.status)))")
                }
            }
        }
        var ok = true
        for name in plistNames {
            let service = SMAppService.daemon(plistName: name)
            let result = Retry.run(attempts: attempts, delay: delay) { () -> Error? in
                do {
                    try service.register()
                    return nil
                } catch {
                    return service.status == .requiresApproval ? nil : error
                }
            }
            if let error = result.error {
                fputs("\(name): registration failed after \(result.tries) attempts with \(describe(error)) (status: \(describe(service.status)))\n", stderr)
                ok = false
            } else if service.status == .requiresApproval {
                print("\(name): registered, waiting for approval in Login Items & Extensions")
                ok = false
            } else if service.status != .enabled {
                fputs("\(name): registration did not enable the daemon (\(describe(service.status)))\n", stderr)
                ok = false
            } else {
                let note = result.tries > 1 ? " after \(result.tries) attempts" : ""
                print("\(name): registered (\(describe(service.status)))\(note)")
            }
        }
        return ok
    }

    /// Unregisters every daemon this app registered. launchd stops each job.
    static func unregisterAll(plistNames: [String] = kReportMateDaemonPlistNames) -> Bool {
        guard getuid() == 0 else {
            fputs("ERROR: --unregister-daemons must run as root\n", stderr)
            return false
        }
        var ok = true
        for name in plistNames {
            let service = SMAppService.daemon(plistName: name)
            guard service.status != .notRegistered, service.status != .notFound else {
                print("\(name): not registered")
                continue
            }
            if let error = unregister(service) {
                fputs("\(name): unregister failed with \(describe(error)) (status: \(describe(service.status)))\n", stderr)
                ok = false
            } else {
                print("\(name): unregistered")
            }
        }
        return ok
    }

    /// Unregisters one daemon and waits for launchd to finish; nil on success.
    private static func unregister(_ service: SMAppService) -> Error? {
        let done = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var failure: Error?
        service.unregister { error in
            failure = error
            done.signal()
        }
        done.wait()
        return failure
    }

    private static func describe(_ error: Error) -> String {
        let failure = error as NSError
        var description = "\(failure.domain) [\(failure.code)]: \(failure.localizedDescription)"
        if let underlying = failure.userInfo[NSUnderlyingErrorKey] as? NSError {
            description += " (underlying: \(underlying.domain) [\(underlying.code)]: \(underlying.localizedDescription))"
        }
        return description
    }

    static func describe(_ status: SMAppService.Status) -> String {
        switch status {
        case .enabled: return "enabled"
        case .requiresApproval: return "waiting for approval"
        case .notRegistered: return "not registered"
        case .notFound: return "plist not found in the app bundle"
        @unknown default: return "unknown"
        }
    }
}

/// Runs an operation until it succeeds or the attempts run out.
enum Retry {
    struct Outcome {
        let error: Error?
        let tries: Int
    }

    static func run(
        attempts: Int,
        delay: TimeInterval,
        sleep: (TimeInterval) -> Void = { Thread.sleep(forTimeInterval: $0) },
        _ operation: () -> Error?
    ) -> Outcome {
        var last: Error?
        for attempt in 1...max(1, attempts) {
            last = operation()
            if last == nil { return Outcome(error: nil, tries: attempt) }
            if attempt < attempts { sleep(delay) }
        }
        return Outcome(error: last, tries: max(1, attempts))
    }
}
