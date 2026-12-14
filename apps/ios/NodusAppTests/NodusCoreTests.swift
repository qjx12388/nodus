import XCTest
@testable import NodusApp

final class NodusCoreTests: XCTestCase {
    func testVaultCrudKeysSnippetsAutocompleteRedactionAndEmulator() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let db = dir.appendingPathComponent("ios_test.db").path
        let core = try NodusMobileCore(dbPath: db)
        XCTAssertFalse(core.isInitialized())

        let recovery = try core.initPersonalFast(password: "ios-master-secret")
        XCTAssertTrue(recovery.hasPrefix("NODUS-"))
        XCTAssertTrue(core.isInitialized())
        XCTAssertTrue(core.isUnlocked())

        let vid = try core.personalVaultId()
        let hostId = try core.upsertHost(
            vaultId: vid,
            hostId: nil,
            label: "ios-prod-host",
            address: "10.20.30.40",
            port: 22,
            protocol: "ssh",
            username: "ubuntu",
            tags: ["ios"]
        )
        let hosts = try core.listHosts(vaultId: vid)
        XCTAssertEqual(hosts.count, 1)
        XCTAssertEqual(hosts[0].id, hostId)

        let key = try core.generateSshKey(vaultId: vid, label: "ios-key", algorithm: "ed25519")
        XCTAssertTrue(key.fingerprintSha256.hasPrefix("SHA256:"))

        let rendered = try core.renderSnippetText(
            script: "docker logs --tail {{lines:100}} {{svc}}",
            varsJson: "{\"svc\":\"api\"}"
        )
        XCTAssertEqual(rendered, "docker logs --tail 100 api")

        let redacted = core.redactSecrets(text: "Authorization: Bearer super_secret_token_value_999")
        XCTAssertFalse(redacted.contains("super_secret_token_value_999"))
        XCTAssertFalse(core.suggestCommands(vaultId: vid, hostId: hostId, prefix: "sys").isEmpty)

        core.lock()
        XCTAssertFalse(core.isUnlocked())
        let kek = try core.unlock(password: "ios-master-secret")
        core.lock()
        try core.unlockWithKek(kekBytes: kek)
        XCTAssertTrue(core.isUnlocked())

        let emu = MobileTerminalSession.newEmulator(cols: 80, rows: 24)
        let snap0 = emu.snapshotIfDirty(lastSeq: 0, themeId: "termius-dark")
        XCTAssertNotNil(snap0)
        XCTAssertNil(emu.snapshotIfDirty(lastSeq: snap0!.seq, themeId: "termius-dark"))
        emu.feedRawBytes(bytes: Data("iOS Simulator VT100 OK\r\n".utf8))
        let snap = emu.snapshotIfDirty(lastSeq: snap0!.seq, themeId: "termius-dark")!
        XCTAssertTrue(snap.seq > snap0!.seq)
        XCTAssertTrue(snap.lines[0].contains("iOS Simulator VT100 OK"))
    }
}
