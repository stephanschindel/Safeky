// SPDX-License-Identifier: GPL-3.0-or-later
import Darwin
import Foundation

struct BrokerClientError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// Authenticated local client for the Safeky desktop broker. Connects to the
/// Unix domain socket `broker.sock` inside the shared App Group container and
/// sends the token from `broker.token`. No TCP port is used.
final class BrokerClient {
    private let groupIdentifier = "group.org.safeky.desktop"
    private let maxResponseBytes = 1_048_576

    func call(method: String, params: [String: Any]) throws -> [String: Any] {
        guard let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: groupIdentifier
        ) else {
            throw BrokerClientError(message: "App-Group-Container nicht verfügbar")
        }
        let tokenURL = container.appendingPathComponent("broker.token")
        let socketURL = container.appendingPathComponent("broker.sock")
        let token = try String(contentsOf: tokenURL, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if token.isEmpty {
            throw BrokerClientError(message: "Desktop-Broker-Token fehlt")
        }
        let request: [String: Any] = [
            "token": token,
            "method": method,
            "params": params,
        ]
        var payload = try JSONSerialization.data(withJSONObject: request, options: [])
        payload.append(0x0A)

        let descriptor = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        if descriptor < 0 {
            throw BrokerClientError(message: "Unix-Socket konnte nicht erstellt werden")
        }
        defer { Darwin.close(descriptor) }

        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketURL.path.utf8CString)
        let maxPathLength = MemoryLayout.size(ofValue: address.sun_path)
        if pathBytes.count > maxPathLength {
            throw BrokerClientError(message: "Broker-Socket-Pfad ist zu lang")
        }
        withUnsafeMutablePointer(to: &address.sun_path) { pathPointer in
            pathPointer.withMemoryRebound(to: CChar.self, capacity: maxPathLength) { destination in
                for (index, byte) in pathBytes.enumerated() {
                    destination[index] = byte
                }
            }
        }
        let addressLength = socklen_t(MemoryLayout<sockaddr_un>.size)
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketPointer in
                Darwin.connect(descriptor, socketPointer, addressLength)
            }
        }
        if connected != 0 {
            throw BrokerClientError(message: "Desktop-Broker nicht erreichbar")
        }

        try payload.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var sent = 0
            while sent < rawBuffer.count {
                let written = Darwin.write(
                    descriptor,
                    base.advanced(by: sent),
                    rawBuffer.count - sent
                )
                if written <= 0 {
                    throw BrokerClientError(message: "Schreiben an Desktop-Broker fehlgeschlagen")
                }
                sent += written
            }
        }

        var responseData = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while !responseData.contains(0x0A) {
            let readCount = buffer.withUnsafeMutableBytes { rawBuffer -> Int in
                guard let base = rawBuffer.baseAddress else { return -1 }
                return Darwin.read(descriptor, base, rawBuffer.count)
            }
            if readCount <= 0 {
                break
            }
            responseData.append(contentsOf: buffer[0..<readCount])
            if responseData.count > maxResponseBytes {
                throw BrokerClientError(message: "Broker-Antwort zu groß")
            }
        }
        guard let newlineIndex = responseData.firstIndex(of: 0x0A) else {
            throw BrokerClientError(message: "Leere Broker-Antwort")
        }
        let line = Data(responseData[..<newlineIndex])
        guard let object = try JSONSerialization.jsonObject(with: line) as? [String: Any] else {
            throw BrokerClientError(message: "Ungültige Broker-Antwort")
        }
        if object["ok"] as? Bool != true {
            throw BrokerClientError(
                message: object["error"] as? String ?? "Desktop-Broker meldet einen Fehler"
            )
        }
        guard let data = object["data"] as? [String: Any] else {
            throw BrokerClientError(message: "Broker-Antwort ohne Daten")
        }
        return data
    }
}
