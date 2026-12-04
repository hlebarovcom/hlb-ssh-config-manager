import Foundation
import Observation

/// A change waiting for the user to confirm it.
struct Pending: Equatable {
    let title: String
    let args: [String]
    let diff: String
    let base: String
    let dangers: [Finding]
    var risks: [String] = []
    var isConnect = false

    var needsTypedYes: Bool { !dangers.isEmpty || !risks.isEmpty }

    static func == (a: Pending, b: Pending) -> Bool { a.args == b.args && a.base == b.base && a.risks == b.risks }
}

enum Screen: Equatable {
    case list
    case edit(HostDraft)
    case confirm(Pending)
    case backups
}

@MainActor
@Observable
final class Store {
    var hosts: [SSHHost] = []
    var path = ""
    var hash = ""
    var query = ""
    var screen: Screen = .list
    var status = ""
    var isError = false
    var busy = false
    var identities: [String] = []
    var backups: [Backup] = []
    var problems: [Finding] = []

    var filtered: [SSHHost] { hosts.filter { $0.matches(query) } }

    func say(_ s: String, error: Bool = false) {
        status = s
        isError = error
    }

    func load() async {
        do {
            let list = try CLI.decode(HostList.self, try await CLI.run(["list"]))
            hosts = list.hosts
            path = list.path
            hash = list.hash
            problems = hosts.flatMap(\.findings).filter { $0.active && $0.level == "critical" }
            if let ids = try? CLI.decode([String].self, try await CLI.run(["keys"])) { identities = ids }
        } catch {
            say(error.localizedDescription, error: true)
        }
    }

    /// Every write goes through a dry run first so the user sees the diff.
    func propose(_ title: String, _ args: [String]) async {
        busy = true
        defer { busy = false }
        do {
            let dr = try CLI.decode(DryRun.self, try await CLI.run(args + ["--dry-run"]))
            if dr.diff.isEmpty {
                say("Nothing to change")
                screen = .list
                return
            }
            screen = .confirm(Pending(title: title, args: args, diff: dr.diff, base: dr.base ?? hash, dangers: dr.newDangers ?? []))
        } catch {
            say(error.localizedDescription, error: true)
        }
    }

    func apply(_ p: Pending) async {
        busy = true
        defer { busy = false }
        var args = p.args
        if p.needsTypedYes { args.append("--allow-dangerous") }
        do {
            if p.isConnect {
                _ = try await CLI.run(args)
                say("Opened in Terminal")
            } else {
                let r = try CLI.decode(WriteResult.self, try await CLI.run(args + ["--expect-hash", p.base]))
                var msg = r.changed ? "Saved" : "No change"
                if let b = r.backup { msg += " (backup \(b))" }
                if let n = r.notes, !n.isEmpty { msg += ". Note: " + n.joined(separator: "; ") }
                say(msg, error: !(r.notes ?? []).isEmpty)
            }
        } catch let e as CLIError where e.code == CLI.conflict {
            say("The file changed on disk. Reloaded; nothing was written.", error: true)
        } catch {
            say(error.localizedDescription, error: true)
        }
        screen = .list
        await load()
    }

    func toggle(_ h: SSHHost) async {
        await propose((h.enabled ? "Disable " : "Enable ") + h.name, ["toggle", h.ref])
    }

    func delete(_ h: SSHHost) async {
        await propose("Delete " + h.name, ["rm", h.ref, "--yes"])
    }

    func duplicate(_ h: SSHHost, as alias: String) async {
        await propose("Duplicate " + h.name, ["dup", h.ref, alias])
    }

    func undo() async {
        await propose("Undo last change", ["undo"])
    }

    func restore(_ b: Backup) async {
        await propose("Restore " + b.name, ["undo", b.name])
    }

    func save(_ d: HostDraft) async {
        await propose(d.original == nil ? "Add " + d.alias : "Save " + (d.original?.name ?? ""), d.arguments())
    }

    func loadBackups() async {
        do {
            backups = try CLI.decode([Backup].self, try await CLI.run(["backups"]))
            screen = .backups
        } catch {
            say(error.localizedDescription, error: true)
        }
    }

    func connect(_ h: SSHHost) async {
        let args = ["connect", h.name, "--terminal", "Terminal"]
        do {
            _ = try await CLI.run(args)
            say("Opened \(h.name) in Terminal")
        } catch let CLIError.failed(_, code, risks) where code == CLI.dangerous {
            screen = .confirm(Pending(title: "Connecting to \(h.name) runs commands", args: args, diff: "", base: hash, dangers: [], risks: risks, isConnect: true))
        } catch {
            say(error.localizedDescription, error: true)
        }
    }
}
