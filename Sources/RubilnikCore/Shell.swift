import Foundation

/// Runs a helper binary and collects its output.
///
/// Every pipe end is closed explicitly and the whole call sits in its own autorelease pool.
/// Without that, a long-lived thread that never drains a pool (the daemon's monitor loop)
/// loses one file descriptor per spawn and, within minutes, can no longer start `route`,
/// `ps` or `pfctl` at all.
enum Shell {
    private final class DataBox: @unchecked Sendable { var data = Data() }

    static func run(_ path: String, _ args: [String]) -> (status: Int32, out: String, err: String)? {
        autoreleasepool {
            let task = Process()
            task.executableURL = URL(fileURLWithPath: path)
            task.arguments = args
            let outPipe = Pipe()
            let errPipe = Pipe()
            task.standardOutput = outPipe
            task.standardError = errPipe
            defer {
                for handle in [outPipe.fileHandleForReading, outPipe.fileHandleForWriting,
                               errPipe.fileHandleForReading, errPipe.fileHandleForWriting] {
                    try? handle.close()
                }
            }
            do { try task.run() } catch { return nil }

            // stderr is drained on a second thread so a chatty child cannot block on a full pipe.
            let errBox = DataBox()
            let group = DispatchGroup()
            group.enter()
            DispatchQueue.global().async {
                errBox.data = errPipe.fileHandleForReading.readDataToEndOfFile()
                group.leave()
            }
            let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
            group.wait()
            task.waitUntilExit()
            return (task.terminationStatus, String(decoding: outData, as: UTF8.self), String(decoding: errBox.data, as: UTF8.self))
        }
    }
}
