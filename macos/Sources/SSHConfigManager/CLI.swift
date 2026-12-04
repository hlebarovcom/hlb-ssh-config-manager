import Foundation

/// Errors from the bundled sshcm helper.
enum CLIError: Error, LocalizedError {
    case missingHelper
    case failed(String, code: Int, risks: [String])
    case timeout
    case badOutput

    var errorDescription: String? {
        switch self {
        case .missingHelper: return "The bundled sshcm helper is missing. Reinstall the app."
        case .failed(let msg, _, _): return msg
        case .timeout: return "sshcm did not answer in time."
        case .badOutput: return "sshcm returned unexpected output."
        }
    }

    var code: Int {
        if case .failed(_, let c, _) = self { return c }
        return 1
    }
}

/// Runs the sshcm binary shipped inside the app bundle. It is located by
/// absolute path in Contents/MacOS, never looked up on PATH, and is always
/// started with an argument array, never through a shell.
enum CLI {
    static let dangerous = 3
    static let conflict = 4

    static func helperURL() throws -> URL {
        guard let url = Bundle.main.url(forAuxiliaryExecutable: "sshcm") else {
            throw CLIError.missingHelper
        }
        let bundle = Bundle.main.bundleURL.standardizedFileURL.resolvingSymlinksInPath().path
        let helper = url.standardizedFileURL.resolvingSymlinksInPath().path
        guard helper.hasPrefix(bundle + "/") else { throw CLIError.missingHelper }
        return url
    }

    struct ErrorOut: Decodable {
        let error: String
        let code: Int
        let risks: [String]?
    }

    /// Runs sshcm with --json and returns stdout. Exit codes other than 0
    /// become CLIError.failed with the message sshcm reported.
    static func run(_ args: [String]) async throws -> Data {
        let url = try helperURL()
        return try await Task.detached(priority: .userInitiated) {
            let p = Process()
            p.executableURL = url
            p.arguments = ["--json"] + args
            var env = ProcessInfo.processInfo.environment
            env.removeValue(forKey: "SSHCM_CONFIG")
            p.environment = env
            let out = Pipe()
            p.standardOutput = out
            p.standardError = FileHandle.nullDevice
            p.standardInput = FileHandle.nullDevice
            try p.run()
            let killer = DispatchWorkItem { if p.isRunning { p.terminate() } }
            DispatchQueue.global().asyncAfter(deadline: .now() + 60, execute: killer)
            let data = (try? out.fileHandleForReading.readToEnd()) ?? Data()
            p.waitUntilExit()
            killer.cancel()
            if p.terminationReason == .uncaughtSignal { throw CLIError.timeout }
            if p.terminationStatus != 0 {
                if let e = try? JSONDecoder().decode(ErrorOut.self, from: data) {
                    throw CLIError.failed(e.error, code: e.code, risks: e.risks ?? [])
                }
                throw CLIError.failed("sshcm exited with status \(p.terminationStatus)", code: Int(p.terminationStatus), risks: [])
            }
            return data
        }.value
    }

    static func decode<T: Decodable>(_ type: T.Type, _ data: Data) throws -> T {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        d.dateDecodingStrategy = .iso8601
        do { return try d.decode(type, from: data) } catch { throw CLIError.badOutput }
    }
}
