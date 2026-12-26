package com.example.websitetopk

import java.security.MessageDigest

/** Verify the current signer of both apps against the permanent release certificate. */
internal object UpdateSigning {
    const val PIN = "31da8d9b0d20c5a3a0370baa40e568a24e225acb5b747b7987416ac033a82929"
    enum class Result { MATCH, INSTALLED_UNAVAILABLE, ARCHIVE_UNAVAILABLE, INSTALLED_UNTRUSTED, ARCHIVE_UNTRUSTED }
    fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
        .digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }
    fun validate(installed: Set<String>, archive: Set<String>): Result = when {
        installed.isEmpty() -> Result.INSTALLED_UNAVAILABLE
        installed != setOf(PIN) -> Result.INSTALLED_UNTRUSTED
        archive.isEmpty() -> Result.ARCHIVE_UNAVAILABLE
        archive != installed -> Result.ARCHIVE_UNTRUSTED
        else -> Result.MATCH
    }
}
