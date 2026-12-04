import Foundation

struct HostOption: Decodable, Hashable {
    let key: String
    let value: String
    let line: Int
}

struct Finding: Decodable, Hashable {
    let level: String
    let host: String
    let line: Int
    let key: String?
    let value: String?
    let message: String
    let active: Bool
}

struct SSHHost: Decodable, Identifiable, Hashable {
    let id: Int
    let kind: String
    let patterns: [String]
    let enabled: Bool
    let options: [HostOption]
    let tags: [String]
    let desc: String?
    let line: Int
    let anomaly: String?
    let findings: [Finding]
    let risk: String
    let readOnly: Bool

    var name: String { patterns.first ?? "" }
    /// "#N" always addresses exactly this block, even with duplicate names.
    var ref: String { "#\(id + 1)" }
    var title: String { kind == "match" ? "Match " + patterns.joined(separator: " ") : patterns.joined(separator: " ") }

    func get(_ key: String) -> String {
        options.first { $0.key.caseInsensitiveCompare(key) == .orderedSame }?.value ?? ""
    }

    func values(_ key: String) -> [String] {
        options.filter { $0.key.caseInsensitiveCompare(key) == .orderedSame }.map(\.value)
    }

    func matches(_ q: String) -> Bool {
        if q.isEmpty { return true }
        let hay = ([get("HostName"), get("User"), desc ?? ""] + patterns + tags).joined(separator: " ")
        return hay.localizedCaseInsensitiveContains(q)
    }
}

struct HostList: Decodable {
    let path: String
    let hash: String
    let hosts: [SSHHost]
}

struct DryRun: Decodable {
    let diff: String
    let base: String?
    let newDangers: [Finding]?
    let changed: Bool?
}

struct WriteResult: Decodable {
    let changed: Bool
    let backup: String?
    let notes: [String]?
}

struct Backup: Decodable, Identifiable, Hashable {
    let name: String
    let time: Date
    let size: Int
    var id: String { name }
}

/// Editable copy of a host for the form.
struct HostDraft: Equatable {
    var original: SSHHost?
    var alias = ""
    var hostName = ""
    var user = ""
    var port = ""
    var proxyJump = ""
    var identity = ""
    var tags = ""
    var desc = ""

    init(_ h: SSHHost? = nil) {
        original = h
        guard let h else { return }
        alias = h.name
        hostName = h.get("HostName")
        user = h.get("User")
        port = h.get("Port")
        proxyJump = h.get("ProxyJump")
        identity = h.values("IdentityFile").joined(separator: ", ")
        tags = h.tags.joined(separator: ", ")
        desc = h.desc ?? ""
    }

    static func == (a: HostDraft, b: HostDraft) -> Bool {
        a.alias == b.alias && a.hostName == b.hostName && a.user == b.user && a.port == b.port &&
            a.proxyJump == b.proxyJump && a.identity == b.identity && a.tags == b.tags && a.desc == b.desc &&
            a.original?.id == b.original?.id
    }

    private func trim(_ s: String) -> String { s.trimmingCharacters(in: .whitespaces) }

    /// Builds sshcm arguments. Values are passed as separate argv entries;
    /// sshcm validates every one of them.
    func arguments() -> [String] {
        let base = HostDraft(original)
        var args: [String]
        if let o = original {
            args = ["edit", o.ref]
            if trim(alias) != base.alias { args += ["--rename", trim(alias)] }
        } else {
            args = ["add", trim(alias)]
        }
        let pairs: [(String, String, String, String)] = [
            ("--hostname", "HostName", hostName, base.hostName),
            ("--user", "User", user, base.user),
            ("--port", "Port", port, base.port),
            ("--proxyjump", "ProxyJump", proxyJump, base.proxyJump),
        ]
        for (flag, key, v, old) in pairs where trim(v) != old {
            if trim(v).isEmpty {
                if original != nil { args += ["--unset", key] }
            } else {
                args += [flag, trim(v)]
            }
        }
        if trim(identity) != base.identity {
            let ids = identity.split(separator: ",").map { trim(String($0)) }.filter { !$0.isEmpty }
            if ids.isEmpty {
                if original != nil { args += ["--unset", "IdentityFile"] }
            } else {
                for i in ids { args += ["--identity", i] }
            }
        }
        if trim(tags) != base.tags || original == nil && !trim(tags).isEmpty { args += ["--tags", trim(tags)] }
        if trim(desc) != base.desc || original == nil && !trim(desc).isEmpty { args += ["--desc", trim(desc)] }
        return args
    }
}
