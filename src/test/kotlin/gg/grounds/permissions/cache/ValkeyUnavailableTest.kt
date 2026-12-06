package gg.grounds.permissions.cache

import com.fasterxml.jackson.databind.ObjectMapper
import gg.grounds.permissions.domain.RoleDefinition
import io.quarkus.redis.datasource.keys.ReactiveKeyCommands
import io.quarkus.redis.datasource.value.ReactiveValueCommands
import io.smallrye.mutiny.Uni
import io.vertx.mutiny.redis.client.Response
import java.time.Duration
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.kotlin.mock

class ValkeyUnavailableTest {
    private val reads = AtomicInteger()
    private val writes = AtomicInteger()
    @Volatile private var readResult: Uni<Map<String, String>> = Uni.createFrom().nothing()
    private val deletedKeys = CopyOnWriteArrayList<String>()
    private val values =
        mock<ReactiveValueCommands<String, String>>(
            defaultAnswer = { invocation ->
                when (invocation.method.name) {
                    "mget" -> {
                        reads.incrementAndGet()
                        readResult
                    }
                    else -> null
                }
            }
        )
    private val keys =
        mock<ReactiveKeyCommands<String>>(
            defaultAnswer = { invocation ->
                if (invocation.method.name == "del") {
                    (invocation.rawArguments[0] as Array<*>).forEach { deletedKeys += it as String }
                    Uni.createFrom().item(1)
                } else {
                    null
                }
            }
        )
    private val now = AtomicLong(0)
    private val breakerTripped = CountDownLatch(1)
    private var writeResult: Uni<List<Response>> =
        Uni.createFrom().failure(IllegalStateException("down"))
    private val l2 =
        ValkeyPlayerPolicyL2(
            values,
            keys,
            {
                writes.incrementAndGet()
                writeResult
            },
            ObjectMapper(),
            ttl = Duration.ofMinutes(5),
            timeout = Duration.ofMillis(50),
            nanoTime = {
                breakerTripped.countDown()
                now.get()
            },
        )

    @Test
    fun aHangingValkeyCostsOneTimeoutThenReadsAreSkippedUntilThePauseEnds() {
        val playerIds = setOf(UUID.randomUUID())

        assertTrue(l2.getAll(playerIds, 1).isEmpty())
        assertTrue(l2.getAll(playerIds, 1).isEmpty())
        assertEquals(1, reads.get())

        now.addAndGet(ValkeyPlayerPolicyL2.OPEN_DURATION.toNanos() + 1)
        assertTrue(l2.getAll(playerIds, 1).isEmpty())
        assertEquals(2, reads.get())
    }

    @Test
    fun invalidationsAreStillSentWhileReadsArePaused() {
        readResult = Uni.createFrom().failure(IllegalStateException("down"))
        val playerId = UUID.randomUUID()
        l2.getAll(setOf(playerId), 3)

        l2.delete(playerId, 3)

        assertEquals(listOf(ValkeyPlayerPolicyL2.key(playerId, 3)), deletedKeys)
    }

    @Test
    fun snapshotsFallBackToTheDatabaseWhenValkeyFails() {
        readResult = Uni.createFrom().failure(IllegalStateException("down"))
        val playerId = UUID.randomUUID()
        val cache = cache()
        cache.globals()
        assertEquals(playerId, cache.player(playerId).playerId)
        assertEquals(1, reads.get())
    }

    @Test
    fun admissionWaitsForBothOriginalValkeyCommandsAfterReadTimeoutAndDatabaseFallback() {
        for (completeReadFirst in listOf(true, false)) {
            now.addAndGet(ValkeyPlayerPolicyL2.OPEN_DURATION.toNanos() + 1)
            val read = CompletableFuture<Map<String, String>>()
            val write = CompletableFuture<List<Response>>()
            readResult = Uni.createFrom().completionStage(read)
            writeResult = Uni.createFrom().completionStage(write)
            cache().use { cache ->
                cache.globals()
                val player = UUID.randomUUID()
                val next = UUID.randomUUID()
                assertEquals(player, cache.player(player).playerId)
                assertEquals(player, cache.player(player).playerId)
                assertThrows<PlayerLoadUnavailableException> { cache.player(next) }
                if (completeReadFirst) read.complete(emptyMap()) else write.complete(emptyList())
                assertThrows<PlayerLoadUnavailableException> { cache.player(next) }
                read.complete(emptyMap())
                write.complete(emptyList())
                assertEquals(next, cache.player(next).playerId)
            }
        }
    }

    @Test
    fun writeTimeoutAndL1EvictionKeepAdmissionUntilTheOriginalPipelineFails() {
        readResult = Uni.createFrom().item(emptyMap())
        val write = CompletableFuture<List<Response>>()
        writeResult = Uni.createFrom().completionStage(write)
        cache(maxPlayers = 0).use { cache ->
            cache.globals()
            val player = UUID.randomUUID()
            assertEquals(player, cache.player(player).playerId)
            assertTrue(breakerTripped.await(5, TimeUnit.SECONDS))
            // The caller can resume before Caffeine's completion listener enforces maximumSize(0).
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (true) {
                try {
                    cache.player(player)
                } catch (_: PlayerLoadUnavailableException) {
                    break
                }
                assertEquals(1, writes.get(), "Eviction started a second physical write")
                check(System.nanoTime() < deadline) { "Completed L1 entry was not evicted" }
                Thread.sleep(1)
            }
            val next = UUID.randomUUID()
            assertThrows<PlayerLoadUnavailableException> { cache.player(next) }
            write.completeExceptionally(IllegalStateException("driver closed"))
            assertEquals(next, cache.player(next).playerId)
        }
    }

    private fun cache(maxPlayers: Long = 10_000) =
        PermissionSnapshotCache(
            SnapshotCacheSettings(maxPlayers = maxPlayers, maxUnfinishedPlayerLoads = 1),
            l2,
            object : PolicyDataSource {
                override fun loadGlobalDefinitions() =
                    GlobalPolicyDefinitions(
                        1,
                        listOf(RoleDefinition(key = "default", name = "Default")),
                        emptyList(),
                        null,
                    )

                override fun loadPlayerPolicyData(playerIds: Set<UUID>) = playerIds.associateWith {
                    PlayerPolicyData(it, 1, emptyList(), emptyList(), emptySet(), null)
                }
            },
        )
}
