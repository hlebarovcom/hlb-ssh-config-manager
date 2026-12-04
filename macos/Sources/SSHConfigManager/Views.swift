import AppKit
import SwiftUI

@main
struct SSHConfigManagerApp: App {
    @State private var store = Store()

    var body: some Scene {
        MenuBarExtra {
            RootView()
                .environment(store)
                .frame(width: 460, height: 560)
                .task { await store.load() }
        } label: {
            Image(systemName: store.problems.isEmpty ? "server.rack" : "exclamationmark.triangle")
        }
        .menuBarExtraStyle(.window)
    }
}

struct RootView: View {
    @Environment(Store.self) private var store

    var body: some View {
        VStack(spacing: 0) {
            switch store.screen {
            case .list: HostListView()
            case .edit(let d): EditView(draft: d)
            case .confirm(let p): ConfirmView(pending: p)
            case .backups: BackupsView()
            }
            if !store.status.isEmpty {
                Divider()
                Text(store.status)
                    .font(.caption)
                    .foregroundStyle(store.isError ? .red : .secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
                    .textSelection(.enabled)
            }
        }
        .disabled(store.busy)
    }
}

struct HostListView: View {
    @Environment(Store.self) private var store
    @State private var dupOf: SSHHost?
    @State private var dupName = ""

    var body: some View {
        @Bindable var store = store
        VStack(spacing: 0) {
            HStack {
                TextField("Search", text: $store.query)
                    .textFieldStyle(.roundedBorder)
                Button { store.screen = .edit(HostDraft()) } label: { Image(systemName: "plus") }
                    .help("Add host")
                Menu {
                    Button("Undo last change") { Task { await store.undo() } }
                    Button("Backups…") { Task { await store.loadBackups() } }
                    Button("Reload") { Task { await store.load() } }
                    Divider()
                    Button("Quit") { NSApplication.shared.terminate(nil) }
                } label: { Image(systemName: "ellipsis.circle") }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
            }
            .padding(8)
            if !store.problems.isEmpty {
                Label("\(store.problems.count) active setting(s) run commands. See host details.", systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
                    .padding(.horizontal, 8)
            }
            List(store.filtered) { h in
                HostRow(host: h)
                    .contextMenu {
                        Button("Connect in Terminal") { Task { await store.connect(h) } }
                            .disabled(!h.enabled || h.kind != "host")
                        Button("Edit…") { store.screen = .edit(HostDraft(h)) }.disabled(h.readOnly)
                        Button("Duplicate…") { dupName = h.name + "-copy"; dupOf = h }.disabled(h.readOnly)
                        Divider()
                        Button("Delete…", role: .destructive) { Task { await store.delete(h) } }.disabled(h.readOnly)
                    }
            }
            .listStyle(.inset)
            Text(store.path)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
                .padding(6)
        }
        .alert("Duplicate host", isPresented: Binding(get: { dupOf != nil }, set: { if !$0 { dupOf = nil } })) {
            TextField("New alias", text: $dupName)
            Button("Review") {
                if let h = dupOf { Task { await store.duplicate(h, as: dupName) } }
                dupOf = nil
            }
            Button("Cancel", role: .cancel) { dupOf = nil }
        }
    }
}

struct HostRow: View {
    @Environment(Store.self) private var store
    let host: SSHHost

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 4) {
                    if host.risk == "critical" {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red)
                    } else if host.risk == "warning" {
                        Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                    }
                    Text(host.title).font(.body.monospaced()).lineLimit(1)
                }
                Text([host.get("User"), host.get("HostName"), host.get("Port")].filter { !$0.isEmpty }.joined(separator: " · "))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                if !host.tags.isEmpty {
                    Text(host.tags.joined(separator: ", ")).font(.caption2).foregroundStyle(.tertiary)
                }
            }
            .help(([host.desc ?? ""] + host.findings.map { "\($0.level): \($0.message)" }).filter { !$0.isEmpty }.joined(separator: "\n"))
            Spacer()
            Toggle("", isOn: Binding(get: { host.enabled }, set: { _ in Task { await store.toggle(host) } }))
                .toggleStyle(.switch)
                .labelsHidden()
                .disabled(host.readOnly)
        }
        .opacity(host.enabled ? 1 : 0.55)
    }
}

struct EditView: View {
    @Environment(Store.self) private var store
    @State var draft: HostDraft

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(draft.original == nil ? "Add host" : "Edit \(draft.original?.name ?? "")").font(.headline)
            Form {
                TextField("Alias", text: $draft.alias)
                TextField("HostName", text: $draft.hostName)
                TextField("User", text: $draft.user)
                TextField("Port", text: $draft.port)
                TextField("ProxyJump", text: $draft.proxyJump)
                HStack {
                    TextField("IdentityFile", text: $draft.identity)
                    if !store.identities.isEmpty {
                        Menu {
                            ForEach(store.identities, id: \.self) { id in
                                Button(id) { draft.identity = id }
                            }
                        } label: { Image(systemName: "key") }
                            .menuStyle(.borderlessButton)
                            .fixedSize()
                            .help("Keys found in ~/.ssh")
                    }
                }
                TextField("Tags", text: $draft.tags, prompt: Text("comma separated"))
                TextField("Description", text: $draft.desc)
            }
            .formStyle(.grouped)
            Spacer()
            HStack {
                Button("Cancel") { store.screen = .list }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Review changes") { Task { await store.save(draft) } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(draft.alias.isEmpty || draft.hostName.isEmpty)
            }
        }
        .padding()
    }
}

struct ConfirmView: View {
    @Environment(Store.self) private var store
    let pending: Pending
    @State private var typed = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(pending.title).font(.headline)
            if !pending.diff.isEmpty {
                ScrollView([.vertical, .horizontal]) {
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(Array(pending.diff.split(separator: "\n", omittingEmptySubsequences: false).enumerated()), id: \.offset) { _, line in
                            Text(String(line))
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(color(for: line))
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    .padding(6)
                    .textSelection(.enabled)
                }
                .background(Color(nsColor: .textBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 6))
            }
            ForEach(pending.dangers, id: \.self) { d in
                Label("\(d.host): \(d.message)", systemImage: "exclamationmark.octagon.fill")
                    .foregroundStyle(.red)
                    .font(.caption)
            }
            ForEach(pending.risks, id: \.self) { r in
                Label("Will run: \(r)", systemImage: "exclamationmark.octagon.fill")
                    .foregroundStyle(.red)
                    .font(.caption)
            }
            if pending.needsTypedYes {
                TextField("Type yes to continue", text: $typed)
                    .textFieldStyle(.roundedBorder)
            }
            HStack {
                Button("Cancel") { store.screen = .list; store.say("Cancelled") }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button(pending.isConnect ? "Connect" : "Apply") { Task { await store.apply(pending) } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(pending.needsTypedYes && typed != "yes")
            }
        }
        .padding()
    }

    private func color(for line: Substring) -> Color {
        if line.hasPrefix("+++") || line.hasPrefix("---") || line.hasPrefix("@@") { return .secondary }
        if line.hasPrefix("+") { return .green }
        if line.hasPrefix("-") { return .red }
        return .primary
    }
}

struct BackupsView: View {
    @Environment(Store.self) private var store

    var body: some View {
        VStack(alignment: .leading) {
            Text("Backups").font(.headline).padding([.top, .horizontal])
            List(store.backups) { b in
                HStack {
                    Text(b.time.formatted(date: .abbreviated, time: .standard))
                    Spacer()
                    Text("\(b.size) bytes").foregroundStyle(.secondary).font(.caption)
                    Button("Restore…") { Task { await store.restore(b) } }
                }
            }
            HStack {
                Button("Back") { store.screen = .list }.keyboardShortcut(.cancelAction)
            }
            .padding()
        }
    }
}
