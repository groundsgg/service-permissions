package gg.grounds.permissions.cache

import gg.grounds.permissions.domain.RoleDefinition
import java.time.Instant
import java.util.UUID
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class PermissionSnapshotCacheTest {
    private val source = FakePolicyDataSource()

    @Test
    fun concurrentMissesLoadEachPlayerOnceInFewBatches() {
        val cache = PermissionSnapshotCache(SnapshotCacheSettings(), DisabledPlayerPolicyL2, source)
        val players = List(200) { UUID.randomUUID() }
        source.batchDelayMillis = 50
        val executor = Executors.newFixedThreadPool(400)
        val start = CountDownLatch(1)
        try {
            val calls =
                (players + players).map { playerId ->
                    Callable {
                        start.await()
                        cache.player(playerId)
                    }
                }
            val futures = calls.map(executor::submit)
            start.countDown()
            futures.forEach { it.get(10, TimeUnit.SECONDS) }
        } finally {
            executor.shutdownNow()
        }

        assertEquals(players.toSet(), source.loadedPlayers.keys)
        assertTrue(source.loadedPlayers.values.all { it.get() == 1 }, "a player was loaded twice")
        assertTrue(source.batches.get() <= 6, "expected coalesced batches, got ${source.batches}")
    }

    @Test
    fun evictedPlayersAreReloaded() {
        val cache = PermissionSnapshotCache(SnapshotCacheSettings(), DisabledPlayerPolicyL2, source)
        val playerId = UUID.randomUUID()

        cache.player(playerId)
        cache.player(playerId)
        cache.evictPlayer(playerId)
        cache.player(playerId)

        assertEquals(2, source.loadedPlayers.getValue(playerId).get())
    }

    @Test
    fun observedVersionChangeReloadsGlobalsButKeepsUnchangedPlayers() {
        val cache = PermissionSnapshotCache(SnapshotCacheSettings(), DisabledPlayerPolicyL2, source)
        val unchanged = UUID.randomUUID()
        val changed = UUID.randomUUID()
        cache.globals()
        cache.player(unchanged)
        cache.player(changed)

        source.version.set(2)
        cache.observe(2, Instant.EPOCH, setOf(changed))

        assertEquals(2, cache.globals().policyVersion)
        assertEquals(2, source.globalLoads.get())
        cache.player(unchanged)
        cache.player(changed)
        assertEquals(1, source.loadedPlayers.getValue(unchanged).get())
        assertEquals(2, source.loadedPlayers.getValue(changed).get())
    }

    @Test
    fun globalsAreLoadedOnceUntilMarkedStale() {
        val cache = PermissionSnapshotCache(SnapshotCacheSettings(), DisabledPlayerPolicyL2, source)

        repeat(5) { cache.globals() }
        cache.markGlobalsStale()
        cache.globals()

        assertEquals(2, source.globalLoads.get())
    }

    @Test
    fun l2HitsSkipTheDatabaseAndMissesAreWrittenBack() {
        val l2 = FakePlayerPolicyL2()
        val cache = PermissionSnapshotCache(SnapshotCacheSettings(), l2, source)
        val cachedPlayer = UUID.randomUUID()
        val newPlayer = UUID.randomUUID()
        l2.entries[cachedPlayer to 1L] = source.dataFor(cachedPlayer)
        cache.globals()

        cache.player(cachedPlayer)
        cache.player(newPlayer)

        assertEquals(setOf(newPlayer), source.loadedPlayers.keys)
        assertTrue(l2.entries.containsKey(newPlayer to 1L))

        cache.evictPlayer(newPlayer)
        assertTrue(!l2.entries.containsKey(newPlayer to 1L))
    }

    @Test
    fun fullLoaderJoinsPendingWorkAndCountsEvictedActiveLoadsUntilCompletion() {
        val gate = CompletableFuture<Unit>()
        val entered = LinkedBlockingQueue<UUID>()
        source.afterRead = { ids ->
            entered.addAll(ids)
            gate.join()
        }
        val cache =
            PermissionSnapshotCache(
                SnapshotCacheSettings(maxPlayers = 0, maxUnfinishedPlayerLoads = 3),
                DisabledPlayerPolicyL2,
                source,
            )
        cache.use {
            val first = UUID.randomUUID()
            val second = UUID.randomUUID()
            val queued = UUID.randomUUID()
            val retry = UUID.randomUUID()
            try {
                val abandoned = waitingForPlayer(cache, first)
                assertEquals(first, entered.poll(5, TimeUnit.SECONDS))
                val other = waitingForPlayer(cache, second)
                assertEquals(second, entered.poll(5, TimeUnit.SECONDS))
                abandoned.cancel(true)
                val pending = waitingForPlayer(cache, queued)
                cache.evictPlayer(queued)
                val joined = waitingForPlayer(cache, queued)
                cache.evictPlayer(first)
                assertThrows<PlayerLoadUnavailableException> { cache.player(first) }
                assertThrows<PlayerLoadUnavailableException> { cache.player(retry) }
                gate.complete(Unit)
                assertEquals(second, other.get(5, TimeUnit.SECONDS).playerId)
                assertEquals(queued, joined.get(5, TimeUnit.SECONDS).playerId)
                assertEquals(queued, pending.get(5, TimeUnit.SECONDS).playerId)
                assertEquals(1, source.loadedPlayers.getValue(queued).get())
                assertEquals(retry, cache.player(retry).playerId)
            } finally {
                gate.complete(Unit)
            }
        }
    }

    @Test
    fun invalidatedActivePlayerLoadsFreshPolicyWhileOldGenerationIsHeld() {
        val gate = CompletableFuture<Unit>()
        val oldRead = CountDownLatch(1)
        val cache =
            PermissionSnapshotCache(
                SnapshotCacheSettings(maxUnfinishedPlayerLoads = 2),
                DisabledPlayerPolicyL2,
                source,
            )
        val player = UUID.randomUUID()
        source.afterRead = {
            if (source.version.get() == 1L) {
                oldRead.countDown()
                gate.join()
            }
        }
        cache.use {
            try {
                val old = waitingForPlayer(cache, player)
                assertTrue(oldRead.await(5, TimeUnit.SECONDS))
                source.version.set(2)
                cache.evictPlayer(player)
                assertEquals(2, cache.player(player).policyVersion)
                gate.complete(Unit)
                assertEquals(1, old.get(5, TimeUnit.SECONDS).policyVersion)
                assertEquals(2, cache.player(player).policyVersion)
            } finally {
                gate.complete(Unit)
            }
        }
    }

    @Test
    fun failedBatchReleasesAdmissionAndCanBeRetried() {
        val player = UUID.randomUUID()
        val cache =
            PermissionSnapshotCache(
                SnapshotCacheSettings(maxUnfinishedPlayerLoads = 1),
                DisabledPlayerPolicyL2,
                source,
            )
        cache.use {
            source.afterRead = { throw IllegalStateException("test failure") }
            assertThrows<IllegalStateException> { cache.player(player) }
            source.afterRead = {}
            assertEquals(player, cache.player(player).playerId)
        }
    }

    @Test
    fun closingCompletesBothActiveAndPendingWaitersEvenWhileTheDriverIgnoresInterrupts() {
        val gate = CompletableFuture<Unit>()
        val entered = CountDownLatch(1)
        source.afterRead = {
            entered.countDown()
            gate.join()
        }
        val cache =
            PermissionSnapshotCache(
                SnapshotCacheSettings(maxConcurrentLoads = 1, maxUnfinishedPlayerLoads = 2),
                DisabledPlayerPolicyL2,
                source,
            )
        try {
            val active = waitingForPlayer(cache, UUID.randomUUID())
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            val pending = waitingForPlayer(cache, UUID.randomUUID())
            cache.close()
            listOf(active, pending).forEach {
                val failure = assertThrows<ExecutionException> { it.get(5, TimeUnit.SECONDS) }
                assertTrue(failure.cause is PlayerLoadUnavailableException)
            }
            assertThrows<PlayerLoadUnavailableException> { cache.player(UUID.randomUUID()) }
            assertEquals(1, source.batches.get())
        } finally {
            gate.complete(Unit)
            cache.close()
        }
    }

    private fun waitingForPlayer(
        cache: PermissionSnapshotCache,
        player: UUID,
    ): FutureTask<PlayerPolicyData> {
        val call = FutureTask { cache.player(player) }
        val caller = Thread.ofVirtual().start(call)
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (
            caller.state != Thread.State.WAITING ||
                caller.stackTrace.none {
                    it.className == CompletableFuture::class.java.name && it.methodName == "join"
                }
        ) {
            if (call.isDone) error("Player request completed before its held batch: " + call.get())
            check(System.nanoTime() < deadline) { "Caller did not wait for the player load" }
            Thread.sleep(1)
        }
        return call
    }

    private class FakePolicyDataSource : PolicyDataSource {
        val version = AtomicLong(1)
        val globalLoads = AtomicInteger()
        val batches = AtomicInteger()
        val loadedPlayers = ConcurrentHashMap<UUID, AtomicInteger>()
        @Volatile var afterRead: (Set<UUID>) -> Unit = {}
        @Volatile var batchDelayMillis = 0L

        override fun loadGlobalDefinitions(): GlobalPolicyDefinitions {
            globalLoads.incrementAndGet()
            return GlobalPolicyDefinitions(
                policyVersion = version.get(),
                roles = listOf(RoleDefinition(key = "default", name = "Default")),
                groupMappings = emptyList(),
                identityLastSuccessAt = null,
            )
        }

        override fun loadPlayerPolicyData(playerIds: Set<UUID>): Map<UUID, PlayerPolicyData> {
            batches.incrementAndGet()
            Thread.sleep(batchDelayMillis)
            playerIds.forEach {
                loadedPlayers.computeIfAbsent(it) { AtomicInteger() }.incrementAndGet()
            }
            return playerIds.associateWith(::dataFor).also { afterRead(playerIds) }
        }

        fun dataFor(playerId: UUID) =
            PlayerPolicyData(
                playerId = playerId,
                policyVersion = version.get(),
                roleGrants = emptyList(),
                grants = emptyList(),
                groupPaths = emptySet(),
                identityLastSuccessAt = null,
            )
    }

    private class FakePlayerPolicyL2 : PlayerPolicyL2 {
        val entries = ConcurrentHashMap<Pair<UUID, Long>, PlayerPolicyData>()

        override fun getAll(
            playerIds: Set<UUID>,
            policyVersion: Long,
            trackCommand: (CompletableFuture<*>) -> Unit,
        ) = playerIds.mapNotNull { id -> entries[id to policyVersion]?.let { id to it } }.toMap()

        override fun putAll(
            data: Collection<PlayerPolicyData>,
            trackCommand: (CompletableFuture<*>) -> Unit,
        ) {
            data.forEach { entries[it.playerId to it.policyVersion] = it }
        }

        override fun delete(playerId: UUID, policyVersion: Long) {
            entries.remove(playerId to policyVersion)
        }
    }
}
