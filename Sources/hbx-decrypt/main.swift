// hbx-decrypt: open-source exporter for Hushbox vaults.
// Usage: hbx-decrypt <vault-dir> <output-dir>
// The recovery key is read from stdin so it never lands in shell history.
import Foundation
import HushboxCore

let args = CommandLine.arguments
guard args.count == 3 else {
    FileHandle.standardError.write(Data("usage: hbx-decrypt <vault-dir> <output-dir>\n".utf8))
    exit(2)
}
let vaultDir = URL(fileURLWithPath: args[1], isDirectory: true)
let outDir = URL(fileURLWithPath: args[2], isDirectory: true)

FileHandle.standardError.write(Data("Recovery key: ".utf8))
guard let line = readLine(strippingNewline: true) else { exit(2) }

do {
    let key = try RecoveryKey(parsing: line)
    let vault = try Vault.unlock(at: vaultDir, recoveryKey: key)
    let files = try vault.exportAll(to: outDir)
    print("Exported \(files.count) file(s) to \(outDir.path)")
} catch HushboxError.invalidRecoveryKey {
    FileHandle.standardError.write(Data("That recovery key has a typo (checksum failed).\n".utf8))
    exit(1)
} catch HushboxError.wrongSecret {
    FileHandle.standardError.write(Data("This recovery key does not open this vault.\n".utf8))
    exit(1)
} catch {
    FileHandle.standardError.write(Data("Error: \(error)\n".utf8))
    exit(1)
}
