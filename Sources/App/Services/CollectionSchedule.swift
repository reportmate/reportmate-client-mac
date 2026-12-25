//
//  CollectionSchedule.swift
//
//  The collection schedules as the app's own launchd plists define them.
//  build.sh writes those plists into the bundle and SMAppService registers
//  them from there, so reading them back is the only copy of the schedules
//  and module sets the window needs.
//

import Foundation
import ReportMate

struct CollectionSchedule: Identifiable, Equatable {
    let label: String
    let title: String
    let timing: String
    /// The modules the job names, or nil when it collects every enabled one.
    let modules: [String]?
    let plistPath: String

    var id: String { label }

    var plistName: String { (plistPath as NSString).lastPathComponent }

    /// The card's module line. EnabledModules binds every run, so a module
    /// that is turned off is not listed.
    func moduleSummary(enabled: Set<String>) -> String {
        guard let modules else { return "All enabled modules" }
        let run = ModuleSelection.plan(requested: modules, enabled: Array(enabled)).run
        return run.isEmpty ? "Nothing: its modules are turned off" : run.joined(separator: ", ")
    }

    static var bundledDirectory: String {
        Bundle.main.bundleURL.appendingPathComponent("Contents/Library/LaunchDaemons").path
    }

    private static let titles = [
        ("hourly", "Hourly"), ("fourhourly", "Fourhourly"), ("daily", "Daily"),
        ("allmodules", "Full"), ("installs", "Installs"),
    ]

    /// Every collector job in `directory`, in the order of `titles`.
    static func load(directory: String = bundledDirectory) -> [CollectionSchedule] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: directory)) ?? []
        let schedules: [CollectionSchedule] = names.compactMap { name in
            let path = (directory as NSString).appendingPathComponent(name)
            guard name.hasSuffix(".plist"),
                  let data = FileManager.default.contents(atPath: path),
                  let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
                  let label = plist["Label"] as? String,
                  let arguments = plist["ProgramArguments"] as? [String],
                  LaunchMode(arguments) == .collector
            else { return nil }
            let suffix = label.components(separatedBy: ".").last ?? label
            let modules = (value(after: "--run-modules", in: arguments) ?? value(after: "--run-module", in: arguments))?
                .components(separatedBy: ",")
            return CollectionSchedule(
                label: label,
                title: titles.first { $0.0 == suffix }?.1 ?? suffix.capitalized,
                timing: timing(of: plist, arguments: arguments, modules: modules),
                modules: modules,
                plistPath: path
            )
        }
        func rank(_ schedule: CollectionSchedule) -> Int {
            titles.firstIndex { $0.1 == schedule.title } ?? titles.count
        }
        return schedules.sorted { (rank($0), $0.label) < (rank($1), $1.label) }
    }

    private static func value(after flag: String, in arguments: [String]) -> String? {
        guard let index = arguments.firstIndex(of: flag), index + 1 < arguments.count else { return nil }
        return arguments[index + 1]
    }

    private static func timing(of plist: [String: Any], arguments: [String], modules: [String]?) -> String {
        // A calendar job with --random-delay starts anywhere in that window.
        if let calendar = plist["StartCalendarInterval"] as? [String: Any],
           let hour = calendar["Hour"] as? Int,
           let delay = value(after: "--random-delay", in: arguments).flatMap(Int.init) {
            let start = hour * 60 + (calendar["Minute"] as? Int ?? 0)
            let end = start + delay / 60
            return "Daily between \(LaunchdServices.time(hour: start / 60, minute: start % 60))"
                + " and \(LaunchdServices.time(hour: end / 60 % 24, minute: end % 60))"
        }
        // The installs job has no schedule: the Munki postflight kickstarts it.
        if plist["StartInterval"] == nil, plist["StartCalendarInterval"] == nil, modules == ["installs"] {
            return "After each Munki run"
        }
        return LaunchdServices.describeSchedule(plist, kind: .daemon)
    }
}
