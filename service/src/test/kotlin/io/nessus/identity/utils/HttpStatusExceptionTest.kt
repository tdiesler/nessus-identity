package io.nessus.identity.utils

import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.client.*
import io.ktor.client.engine.mock.*
import io.ktor.client.request.*
import io.ktor.http.*
import io.nessus.identity.OAuthClient
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Test
import kotlin.test.assertFailsWith

class HttpStatusExceptionTest {

    @Test
    fun `HttpStatusException preserves cause when wrapping`() {
        val root = IllegalArgumentException("user_pin must be a string")
        val wrapped = HttpStatusException(
            HttpStatusCode.BadRequest,
            "APIError[code=400, message=invalid_request]",
            root
        )

        wrapped.status shouldBe HttpStatusCode.BadRequest
        wrapped.cause shouldBe root
        wrapped.message shouldContain "invalid_request"
        wrapped.toString() shouldContain "400"
    }

    @Test
    fun `httpApiError throws HttpStatusException with optional cause`() {
        val root = RuntimeException("upstream failure")
        val thrown = assertFailsWith<HttpStatusException> {
            httpApiError(HttpStatusCode.Forbidden, "denied", root)
        }

        thrown.status shouldBe HttpStatusCode.Forbidden
        thrown.message shouldBe "denied"
        thrown.cause shouldBe root
    }

    @Test
    fun `handleApiResponse throws HttpStatusException instead of IllegalStateException`() {
        runBlocking {
            val body = """{"error":"invalid_request","error_description":"user_pin must be a string"}"""
            val client = HttpClient(MockEngine) {
                engine {
                    addHandler {
                        respond(
                            content = body,
                            status = HttpStatusCode.BadRequest,
                            headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                        )
                    }
                }
            }

            val res = client.get("https://example.test/token")
            val thrown = assertFailsWith<HttpStatusException> {
                OAuthClient.handleApiResponse<String>(res)
            }

            thrown.status shouldBe HttpStatusCode.BadRequest
            thrown.message shouldContain "user_pin must be a string"
            thrown.shouldBeInstanceOf<HttpStatusException>()
        }
    }

    @Test
    fun `getAuthCodeFromRedirectUrl preserves error as HttpStatusException`() {
        val thrown = assertFailsWith<HttpStatusException> {
            getAuthCodeFromRedirectUrl(
                "https://wallet.example/cb?error=access_denied&error_description=User%20denied"
            )
        }

        thrown.status shouldBe HttpStatusCode.Unauthorized
        thrown.message shouldContain "User denied"
    }

    @Test
    fun `getAuthCodeFromRedirectUrl missing code is HttpStatusException`() {
        val thrown = assertFailsWith<HttpStatusException> {
            getAuthCodeFromRedirectUrl("https://wallet.example/cb")
        }

        thrown.status shouldBe HttpStatusCode.BadRequest
        thrown.message shouldBe "No authorization code"
    }

    @Test
    fun `wrapped token failure keeps original HttpStatusException as cause`() {
        val apiError = HttpStatusException(
            HttpStatusCode.BadRequest,
            "APIError[code=400, message={\"error\":\"invalid_request\"}]"
        )
        val endpoint = "https://oauth.example/token"
        val wrapped = HttpStatusException(
            apiError.status,
            "Token request failed for $endpoint: ${apiError.message}",
            apiError
        )

        wrapped.status shouldBe HttpStatusCode.BadRequest
        wrapped.cause shouldBe apiError
        wrapped.message shouldContain endpoint
        // Caller context (endpoint) is present; original API payload remains on the cause.
        (wrapped.cause as HttpStatusException).message shouldContain "invalid_request"
    }
}
