import Foundation

/// Applies EnabledModules to whatever a run asks for.
public enum ModuleSelection {

    static let knownModules: Set<String> = [
        "hardware", "system", "network", "security", "applications",
        "management", "inventory", "identity", "peripherals", "installs",
    ]

    /// `displays` and `printers` are aliases of `peripherals`.
    static func canonical(_ module: String) -> String {
        let name = module.lowercased()
        return name == "displays" || name == "printers" ? "peripherals" : name
    }

    /// Splits the requested modules into those to collect and those
    /// EnabledModules leaves out. A name that is no module at all stays in
    /// `run`, so it is still reported as unknown.
    public static func plan(requested: [String], enabled: [String]) -> (run: [String], skipped: [String]) {
        let allowed = Set(enabled.map(canonical))
        var run: [String] = []
        var skipped: [String] = []
        for module in requested {
            let name = canonical(module)
            if allowed.contains(name) || !knownModules.contains(name) {
                run.append(module)
            } else {
                skipped.append(module)
            }
        }
        return (run, skipped)
    }

    /// A cached payload without the modules that have been turned off since it
    /// was collected. Nil when it held module data and none of it may be sent.
    public static func filter(payload: [String: Any], enabled: [String]) -> [String: Any]? {
        let disabled = knownModules.subtracting(enabled.map(canonical))
        var result = payload
        var removed = false
        var kept = false

        for key in payload.keys {
            let name = canonical(key)
            guard knownModules.contains(name), !(payload[key] is NSNull) else { continue }
            if disabled.contains(name) {
                result[key] = nil
                removed = true
            } else {
                kept = true
            }
        }
        if let modules = payload["modules"] as? [String: Any] {
            let allowed = modules.filter { !disabled.contains(canonical($0.key)) }
            removed = removed || allowed.count != modules.count
            kept = kept || !allowed.isEmpty
            result["modules"] = allowed
        }
        guard removed else { return payload }
        guard kept else { return nil }

        if var metadata = result["metadata"] as? [String: Any],
           let modules = metadata["enabledModules"] as? [String] {
            metadata["enabledModules"] = modules.filter { !disabled.contains(canonical($0)) }
            result["metadata"] = metadata
        }
        if let events = result["events"] as? [[String: Any]] {
            result["events"] = events.filter { event in
                // The summary event names the modules, so it goes too.
                switch event["moduleId"] as? String {
                case "collection": return false
                case "os_update": return !disabled.contains("system")
                case "managedinstalls", "munkireport": return !disabled.contains("installs")
                case let id?: return !disabled.contains(canonical(id))
                case nil: return true
                }
            }
        }
        return result
    }
}
