package io.github.evokelektrique.tunnelforge

import java.io.ByteArrayInputStream
import java.io.IOException
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.crypto.BadPaddingException
import javax.security.auth.x500.X500Principal

internal class CertificateImportException(
    val code: String,
    message: String,
) : Exception(message)

internal data class ParsedPkcs12Bundle(
    val clientCertPem: String,
    val clientKeyPem: String,
    val caCertPem: String,
    val clientSummary: String,
    val caSummary: String,
)

internal data class ParsedX509Certificate(
    val certPem: String,
    val summary: String,
)

internal data class NormalizedPrivateKeyResult(
    val status: Int,
    val pem: String?,
)

internal data class NativeIpsecAuthConfig(
    val authMode: Int = VpnBridge.IPSEC_AUTH_NONE,
    val clientCertPem: String = "",
    val clientKeyPem: String = "",
    val caCertPem: String = "",
    val hasCustomCa: Boolean = false,
    val verifyServerCert: Boolean = true,
)

/**
 * Parses PKCS#12 (.p12/.pfx), X.509 (PEM/DER), and RSA private key files on Android,
 * and loads Android's system + user CA bundle (AndroidCAStore) inside tunnel services.
 */
internal object IpsecCertificateHelper {
    const val ERROR_WRONG_PASSWORD = "wrong_password"
    const val ERROR_NO_RSA_KEY = "no_rsa_key"
    const val ERROR_KEY_MISMATCH = "key_mismatch"
    const val ERROR_INVALID_FORMAT = "invalid_format"

    private const val MAX_CERT_FILE_BYTES = 128 * 1024
    private const val MAX_KEY_FILE_BYTES = 64 * 1024

    fun parsePkcs12(
        bytes: ByteArray,
        password: String?,
    ): ParsedPkcs12Bundle {
        if (bytes.isEmpty() || bytes.size > MAX_CERT_FILE_BYTES) {
            throw CertificateImportException(ERROR_INVALID_FORMAT, "Certificate bundle is empty or too large.")
        }
        val passChars = (password ?: "").toCharArray()
        val keyStore = KeyStore.getInstance("PKCS12")
        try {
            keyStore.load(ByteArrayInputStream(bytes), passChars)
        } catch (e: Exception) {
            if (isWrongPasswordThrowable(e)) {
                throw CertificateImportException(ERROR_WRONG_PASSWORD, "Incorrect certificate password.")
            }
            throw CertificateImportException(ERROR_INVALID_FORMAT, "Unable to read PKCS#12 certificate bundle.")
        }

        var selectedKey: RSAPrivateKey? = null
        var sawNonRsaKey = false
        var selectedChain: List<X509Certificate> = emptyList()
        val trustedCaCerts = mutableListOf<X509Certificate>()

        val aliases = keyStore.aliases()
        while (aliases.hasMoreElements()) {
            val alias = aliases.nextElement()
            if (keyStore.isKeyEntry(alias) && selectedKey == null) {
                val rawKey =
                    try {
                        keyStore.getKey(alias, passChars)
                    } catch (e: UnrecoverableKeyException) {
                        throw CertificateImportException(ERROR_WRONG_PASSWORD, "Incorrect certificate password.")
                    } catch (e: Exception) {
                        if (isWrongPasswordThrowable(e)) {
                            throw CertificateImportException(ERROR_WRONG_PASSWORD, "Incorrect certificate password.")
                        }
                        throw CertificateImportException(ERROR_INVALID_FORMAT, "Unable to read private key from bundle.")
                    }
                if (rawKey !is RSAPrivateKey) {
                    sawNonRsaKey = true
                    continue
                }
                val chain = keyStore.getCertificateChain(alias)?.filterIsInstance<X509Certificate>().orEmpty()
                if (chain.isEmpty()) continue
                selectedKey = rawKey
                selectedChain = chain
            } else if (keyStore.isCertificateEntry(alias)) {
                val cert = keyStore.getCertificate(alias) as? X509Certificate
                if (cert != null) {
                    trustedCaCerts.add(cert)
                }
            }
        }

        if (selectedKey == null || selectedChain.isEmpty()) {
            if (sawNonRsaKey) {
                throw CertificateImportException(
                    ERROR_NO_RSA_KEY,
                    "Only RSA certificates and private keys are supported for IKEv1 IPsec.",
                )
            }
            throw CertificateImportException(
                ERROR_INVALID_FORMAT,
                "PKCS#12 bundle does not contain a client certificate and private key.",
            )
        }

        val leaf = selectedChain.first()
        val leafPub = leaf.publicKey as? RSAPublicKey
            ?: throw CertificateImportException(
                ERROR_NO_RSA_KEY,
                "Client certificate public key must be RSA.",
            )
        if (leafPub.modulus != selectedKey.modulus) {
            throw CertificateImportException(ERROR_KEY_MISMATCH, "Private key does not match client certificate.")
        }

        val clientSendCerts = mutableListOf(leaf)
        val extractedCas = mutableListOf<X509Certificate>()
        for (cert in selectedChain.drop(1)) {
            if (cert.subjectX500Principal == cert.issuerX500Principal) {
                extractedCas.add(cert)
            } else {
                clientSendCerts.add(cert)
            }
        }
        for (cert in trustedCaCerts) {
            if (extractedCas.none { it.encoded.contentEquals(cert.encoded) }) {
                extractedCas.add(cert)
            }
        }
        if (extractedCas.isEmpty() && selectedChain.size > 1) {
            val tail = selectedChain.last()
            if (tail.basicConstraints >= 0) {
                extractedCas.add(tail)
            }
        }

        val encodedKey = selectedKey.encoded
            ?: throw CertificateImportException(ERROR_INVALID_FORMAT, "Private key cannot be exported from bundle.")
        val clientCertPem = clientSendCerts.joinToString("\n") { encodePem("CERTIFICATE", it.encoded) }
        val clientKeyPem = encodePem("PRIVATE KEY", encodedKey)
        val caCertPem =
            if (extractedCas.isEmpty()) {
                ""
            } else {
                extractedCas.joinToString("\n") { encodePem("CERTIFICATE", it.encoded) }
            }

        return ParsedPkcs12Bundle(
            clientCertPem = clientCertPem,
            clientKeyPem = clientKeyPem,
            caCertPem = caCertPem,
            clientSummary = formatCertificateSummary(leaf),
            caSummary = extractedCas.firstOrNull()?.let(::formatCertificateSummary).orEmpty(),
        )
    }

    fun parseX509Certificates(bytes: ByteArray): ParsedX509Certificate {
        if (bytes.isEmpty() || bytes.size > MAX_CERT_FILE_BYTES) {
            throw CertificateImportException(ERROR_INVALID_FORMAT, "Certificate file is empty or too large.")
        }
        val certs =
            try {
                val cf = CertificateFactory.getInstance("X.509")
                cf.generateCertificates(ByteArrayInputStream(bytes)).filterIsInstance<X509Certificate>()
            } catch (_: Exception) {
                throw CertificateImportException(ERROR_INVALID_FORMAT, "Unsupported or corrupted X.509 certificate.")
            }
        if (certs.isEmpty()) {
            throw CertificateImportException(ERROR_INVALID_FORMAT, "No X.509 certificate found in file.")
        }
        val pem = certs.joinToString("\n") { encodePem("CERTIFICATE", it.encoded) }
        return ParsedX509Certificate(
            certPem = pem,
            summary = formatCertificateSummary(certs.first()),
        )
    }

    fun parsePrivateKey(
        bytes: ByteArray,
        password: String?,
        expectedCertPem: String? = null,
        normalizer: (ByteArray, String?) -> NormalizedPrivateKeyResult = ::normalizeViaNativeBridge,
    ): String {
        if (bytes.isEmpty() || bytes.size > MAX_KEY_FILE_BYTES) {
            throw CertificateImportException(ERROR_INVALID_FORMAT, "Private key file is empty or too large.")
        }
        val normalized = normalizer(bytes, password)
        when (normalized.status) {
            VpnBridge.CERT_ERR_OK -> Unit
            VpnBridge.CERT_ERR_WRONG_PASSWORD ->
                throw CertificateImportException(ERROR_WRONG_PASSWORD, "Incorrect private key passphrase.")
            VpnBridge.CERT_ERR_UNSUPPORTED_KEY ->
                throw CertificateImportException(
                    ERROR_NO_RSA_KEY,
                    "Only RSA private keys are supported for IKEv1 IPsec.",
                )
            else ->
                throw CertificateImportException(ERROR_INVALID_FORMAT, "Unable to parse RSA private key.")
        }
        val keyPem = normalized.pem?.trim().orEmpty()
        if (keyPem.isEmpty()) {
            throw CertificateImportException(ERROR_INVALID_FORMAT, "Unable to normalize RSA private key.")
        }
        val certPem = expectedCertPem?.trim().orEmpty()
        if (certPem.isNotEmpty() && !rsaKeyMatchesCertificate(keyPem, certPem)) {
            throw CertificateImportException(ERROR_KEY_MISMATCH, "Private key does not match the client certificate.")
        }
        return keyPem
    }

    fun loadAndroidCaStorePem(): String {
        return try {
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null)
            val sb = StringBuilder(256 * 1024)
            val aliases = ks.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                val cert = ks.getCertificate(alias) as? X509Certificate ?: continue
                if (sb.isNotEmpty()) sb.append('\n')
                sb.append(encodePem("CERTIFICATE", cert.encoded))
            }
            sb.toString()
        } catch (e: Exception) {
            AppLog.w(TAG, "Failed to load AndroidCAStore: ${e.javaClass.simpleName}")
            ""
        }
    }

    fun resolveNativeIpsecAuth(
        protocol: String,
        ipsecAuth: String,
        clientCertPem: String,
        clientKeyPem: String,
        caCertPem: String,
        verifyServerCert: Boolean,
    ): NativeIpsecAuthConfig {
        val effectiveAuth =
            if (protocol == VpnContract.PROTOCOL_PPTP) {
                VpnContract.IPSEC_AUTH_NONE
            } else {
                VpnContract.normalizeIpsecAuth(ipsecAuth)
            }
        if (effectiveAuth != VpnContract.IPSEC_AUTH_CERT) {
            return NativeIpsecAuthConfig(
                authMode = VpnContract.ipsecAuthCode(effectiveAuth),
                verifyServerCert = true,
            )
        }
        val hasCustomCa = caCertPem.isNotBlank()
        val effectiveCaPem = if (hasCustomCa) caCertPem else loadAndroidCaStorePem()
        return NativeIpsecAuthConfig(
            authMode = VpnBridge.IPSEC_AUTH_CERT,
            clientCertPem = clientCertPem,
            clientKeyPem = clientKeyPem,
            caCertPem = effectiveCaPem,
            hasCustomCa = hasCustomCa,
            verifyServerCert = verifyServerCert,
        )
    }

    fun rsaKeyMatchesCertificate(keyPem: String, certPem: String): Boolean {
        return try {
            val cf = CertificateFactory.getInstance("X.509")
            val certs = cf.generateCertificates(ByteArrayInputStream(certPem.toByteArray(Charsets.UTF_8)))
                .filterIsInstance<X509Certificate>()
            val leaf = certs.firstOrNull() ?: return false
            val pubKey = leaf.publicKey as? RSAPublicKey ?: return false
            val privModulus = extractRsaPrivateKeyModulus(keyPem) ?: return false
            pubKey.modulus == privModulus
        } catch (_: Exception) {
            false
        }
    }

    internal fun formatCertificateSummary(cert: X509Certificate): String {
        val subject = extractCommonNameOrFallback(cert.subjectX500Principal)
        val formatter = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val expiry = formatter.format(cert.notAfter ?: Date(0L))
        return "$subject • $expiry"
    }

    private fun extractCommonNameOrFallback(principal: X500Principal): String {
        val rfc2253 = principal.getName(X500Principal.RFC2253)
        val parts = splitRdnParts(rfc2253)
        val cn = parts.firstOrNull { it.startsWith("CN=", ignoreCase = true) }?.substring(3)?.trim()
        if (!cn.isNullOrEmpty()) return unescapeRdnValue(cn)
        val org = parts.firstOrNull { it.startsWith("O=", ignoreCase = true) }?.substring(2)?.trim()
        if (!org.isNullOrEmpty()) return unescapeRdnValue(org)
        return rfc2253.ifBlank { "X.509" }
    }

    private fun splitRdnParts(dn: String): List<String> {
        val out = mutableListOf<String>()
        val cur = StringBuilder()
        var escaped = false
        for (ch in dn) {
            if (escaped) {
                cur.append('\\').append(ch)
                escaped = false
            } else if (ch == '\\') {
                escaped = true
            } else if (ch == ',' || ch == '+') {
                out.add(cur.toString().trim())
                cur.clear()
            } else {
                cur.append(ch)
            }
        }
        if (cur.isNotEmpty()) {
            out.add(cur.toString().trim())
        }
        return out
    }

    private fun unescapeRdnValue(value: String): String {
        val out = StringBuilder(value.length)
        var i = 0
        while (i < value.length) {
            if (value[i] == '\\' && i + 1 < value.length) {
                out.append(value[i + 1])
                i += 2
            } else {
                out.append(value[i])
                i++
            }
        }
        return out.toString()
    }

    private fun normalizeViaNativeBridge(bytes: ByteArray, password: String?): NormalizedPrivateKeyResult {
        val statusOut = IntArray(1) { VpnBridge.CERT_ERR_INVALID }
        val pem = VpnBridge.nativeNormalizePrivateKeyPem(bytes, password, statusOut)
        return NormalizedPrivateKeyResult(status = statusOut[0], pem = pem)
    }

    private fun extractRsaPrivateKeyModulus(keyPem: String): BigInteger? {
        val pkcs8 = decodePemBody(keyPem, "PRIVATE KEY")
        if (pkcs8 != null) {
            val priv = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
            return (priv as? RSAPrivateCrtKey)?.modulus ?: (priv as? RSAPrivateKey)?.modulus
        }
        val pkcs1 = decodePemBody(keyPem, "RSA PRIVATE KEY") ?: return null
        return parsePkcs1Modulus(pkcs1)
    }

    private fun parsePkcs1Modulus(der: ByteArray): BigInteger? {
        var idx = 0
        if (idx >= der.size || der[idx].toInt() != 0x30) return null
        idx++
        val seqLen = readAsn1Length(der, idx) ?: return null
        idx = seqLen.second
        if (idx + seqLen.first > der.size) return null

        // Skip version INTEGER
        if (idx >= der.size || der[idx].toInt() != 0x02) return null
        idx++
        val verLen = readAsn1Length(der, idx) ?: return null
        idx = verLen.second + verLen.first

        // Read modulus INTEGER
        if (idx >= der.size || der[idx].toInt() != 0x02) return null
        idx++
        val modLen = readAsn1Length(der, idx) ?: return null
        idx = modLen.second
        if (modLen.first <= 0 || idx + modLen.first > der.size) return null
        return BigInteger(1, der.copyOfRange(idx, idx + modLen.first))
    }

    private fun readAsn1Length(der: ByteArray, start: Int): Pair<Int, Int>? {
        if (start >= der.size) return null
        val first = der[start].toInt() and 0xFF
        if ((first and 0x80) == 0) {
            return first to (start + 1)
        }
        val numBytes = first and 0x7F
        if (numBytes == 0 || numBytes > 4 || start + 1 + numBytes > der.size) return null
        var len = 0
        for (i in 0 until numBytes) {
            len = (len shl 8) or (der[start + 1 + i].toInt() and 0xFF)
        }
        return len to (start + 1 + numBytes)
    }

    private fun decodePemBody(pem: String, label: String): ByteArray? {
        val header = "-----BEGIN $label-----"
        val footer = "-----END $label-----"
        val start = pem.indexOf(header)
        val end = pem.indexOf(footer)
        if (start < 0 || end <= start) return null
        val b64 = pem.substring(start + header.length, end).replace("\\s+".toRegex(), "")
        return runCatching { Base64.getDecoder().decode(b64) }.getOrNull()
    }

    private fun encodePem(label: String, der: ByteArray): String {
        val b64 = Base64.getEncoder().encodeToString(der)
        val sb = StringBuilder(b64.length + 64)
        sb.append("-----BEGIN ").append(label).append("-----\n")
        var i = 0
        while (i < b64.length) {
            val end = (i + 64).coerceAtMost(b64.length)
            sb.append(b64, i, end).append('\n')
            i = end
        }
        sb.append("-----END ").append(label).append("-----")
        return sb.toString()
    }

    private fun isWrongPasswordThrowable(e: Throwable): Boolean {
        var cur: Throwable? = e
        while (cur != null) {
            if (cur is UnrecoverableKeyException || cur is BadPaddingException) return true
            val msg = cur.message?.lowercase(Locale.ROOT).orEmpty()
            if (cur is IOException &&
                (msg.contains("password") || msg.contains("mac") || msg.contains("decrypt") || msg.contains("keystore"))
            ) {
                return true
            }
            cur = cur.cause
        }
        return false
    }

    private const val TAG = "IpsecCertHelper"
}
