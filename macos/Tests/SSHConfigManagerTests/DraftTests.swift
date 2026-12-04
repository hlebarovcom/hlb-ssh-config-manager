import Foundation
import Testing
@testable import SSHConfigManager

private func host(_ json: String) throws -> SSHHost {
    let d = JSONDecoder()
    d.keyDecodingStrategy = .convertFromSnakeCase
    return try d.decode(SSHHost.self, from: Data(json.utf8))
}

private let sample = """
{"id":2,"kind":"host","patterns":["web"],"enabled":true,"line":5,"tags":["prod"],"desc":"Web",
 "options":[{"key":"HostName","value":"10.0.0.1","line":6},{"key":"User","value":"deploy","line":7}],
 "findings":[],"risk":"","read_only":false}
"""

@Test func addArguments() {
    var d = HostDraft()
    d.alias = "db"
    d.hostName = "db.internal"
    d.port = "5432"
    d.tags = "a, b"
    #expect(d.arguments() == ["add", "db", "--hostname", "db.internal", "--port", "5432", "--tags", "a, b"])
}

@Test func editOnlySendsChanges() throws {
    var d = HostDraft(try host(sample))
    #expect(d.arguments() == ["edit", "#3"])
    d.user = ""
    d.port = "2222"
    d.alias = "web2"
    #expect(d.arguments() == ["edit", "#3", "--rename", "web2", "--unset", "User", "--port", "2222"])
}

@Test func valuesStaySeparateArguments() {
    var d = HostDraft()
    d.alias = "x"
    d.hostName = "h --opt ProxyCommand=evil"
    // The whole value is one argv entry; sshcm rejects it as a hostname.
    #expect(d.arguments().contains("h --opt ProxyCommand=evil"))
    #expect(!d.arguments().contains("--opt"))
}

@Test func identityList() throws {
    var d = HostDraft(try host(sample))
    d.identity = "~/.ssh/a, ~/.ssh/b"
    #expect(d.arguments() == ["edit", "#3", "--identity", "~/.ssh/a", "--identity", "~/.ssh/b"])
}
