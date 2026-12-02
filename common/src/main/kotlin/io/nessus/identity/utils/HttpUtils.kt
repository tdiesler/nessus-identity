package io.nessus.identity.utils

import io.ktor.client.*
import io.ktor.client.plugins.*
import io.ktor.client.plugins.contentnegotiation.*
import io.ktor.http.*
import io.ktor.serialization.kotlinx.json.*
import kotlinx.serialization.json.*
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.util.*

val http = HttpClient {
    install(ContentNegotiation) {
        json(Json { ignoreUnknownKeys = true })
    }
    install(HttpTimeout) {
        requestTimeoutMillis = 120_000   // whole request must finish in 120s
        connectTimeoutMillis = 30_000    // TCP handshake
        socketTimeoutMillis = 120_000    // inactivity between packets
    }
}

fun base64UrlDecode(input: String): ByteArray = Base64.getUrlDecoder().decode(input)

fun base64UrlEncode(input: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(input)

fun urlEncode(input: String): String = URLEncoder.encode(input, "UTF-8")

fun urlDecode(input: String): String = URLDecoder.decode(input, "UTF-8")

fun urlQueryToMap(url: String): Map<String, String> {
    return URI(url).rawQuery?.split("&")?.associate { p ->
        p.split("=", limit = 2).let { (k, v) -> k to urlDecode(v) }
    } ?: mapOf()
}

fun getAuthCodeFromRedirectUrl(redirectUrl: String): String {
    val authCodeUrl = Url(redirectUrl)
    val error = authCodeUrl.parameters["error"]
    if (error != null) {
        val errorMessage = authCodeUrl.parameters["error_description"]
            ?.let { urlDecode(it) }
        throw HttpStatusException(
            HttpStatusCode.Unauthorized,
            "Authentication Error: $errorMessage"
        )
    }
    val authCode = authCodeUrl.parameters["code"]
        ?: throw HttpStatusException(HttpStatusCode.BadRequest, "No authorization code")
    return authCode
}

/**
 * HTTP/API failure that preserves status and an optional cause so caller context
 * is not swallowed when wrapping remote errors.
 */
class HttpStatusException : RuntimeException {
    val status: HttpStatusCode

    constructor(status: HttpStatusCode, message: String) : super(message) {
        this.status = status
    }

    constructor(status: HttpStatusCode, message: String, cause: Throwable?) : super(message, cause) {
        this.status = status
    }

    /** Recovery-friendly copy constructor for kotlinx.coroutines stacktrace recovery. */
    constructor(message: String, cause: Throwable?) : this(
        status = (cause as? HttpStatusException)?.status ?: HttpStatusCode.InternalServerError,
        message = message,
        cause = cause,
    )

    override fun toString(): String {
        val s = "${javaClass.name}[code=$status]"
        val msg = message
        return if (!msg.isNullOrBlank()) "$s: $msg" else s
    }
}

/**
 * Capture a stack trace at the current call site so it can be attached after a
 * suspend point (where [Throwable.fillInStackTrace] would otherwise only show
 * the resumed continuation — e.g. stacks that stop at sendTokenRequest).
 */
fun captureCallerContext(label: String = "Caller context"): Throwable = Throwable(label)

/**
 * Prefer [cause] when this throwable has none, otherwise attach as suppressed.
 * Keeps pre-suspend caller frames visible when wrapping HTTP/API failures.
 */
fun <T : Throwable> T.withCallerContext(caller: Throwable): T = apply {
    if (cause == null) {
        try {
            initCause(caller)
        } catch (_: IllegalStateException) {
            if (suppressed.none { it === caller }) addSuppressed(caller)
        }
    } else if (this !== caller && cause !== caller && suppressed.none { it === caller }) {
        addSuppressed(caller)
    }
}

/** Non-inline throw helper so stack frames of the caller remain visible. */
fun httpApiError(status: HttpStatusCode, message: String, cause: Throwable? = null): Nothing {
    throw HttpStatusException(status, message, cause)
}

