package org.dune.client.vpn

/** Generation checks independent of Android so stale-intent behavior is unit-testable. */
internal object VpnGeneration {
    fun matches(activeRequestId: Long?, generation: Long, requestId: Long): Boolean =
        activeRequestId == requestId && generation == requestId
}
