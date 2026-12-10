package org.dune.client.vpn

/**
 * Dependency-free unit tests. Run with a Kotlin compiler when JUnit is not part
 * of the application's test classpath (the production build has no test deps).
 */
internal object VpnGenerationTest {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.isEmpty()) { "This test takes no arguments" }
        currentRequestMatches()
        staleRequestDoesNotMatchNewerGeneration()
        missingActiveRequestDoesNotMatch()
        invalidatedRequestDoesNotMatch()
        println("VpnGenerationTest: 4 tests passed")
    }

    private fun currentRequestMatches() {
        check(VpnGeneration.matches(activeRequestId = 7, generation = 7, requestId = 7))
    }

    private fun staleRequestDoesNotMatchNewerGeneration() {
        check(!VpnGeneration.matches(activeRequestId = 8, generation = 8, requestId = 7))
    }

    private fun missingActiveRequestDoesNotMatch() {
        check(!VpnGeneration.matches(activeRequestId = null, generation = 7, requestId = 7))
    }

    private fun invalidatedRequestDoesNotMatch() {
        check(!VpnGeneration.matches(activeRequestId = 7, generation = 8, requestId = 7))
    }
}
