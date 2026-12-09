package io.github.evokelektrique.tunnelforge

import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy

class SubscriptionSchedulePolicyTest {

    @Test
    fun clampsIntervalToWorkManagerBounds() {
        assertEquals(
            SubscriptionSchedulePolicy.MIN_INTERVAL_MINUTES,
            SubscriptionSchedulePolicy.clampIntervalMinutes(1L),
        )
        assertEquals(
            SubscriptionSchedulePolicy.MIN_INTERVAL_MINUTES,
            SubscriptionSchedulePolicy.clampIntervalMinutes(15L),
        )
        assertEquals(
            360L,
            SubscriptionSchedulePolicy.clampIntervalMinutes(360L),
        )
        assertEquals(
            SubscriptionSchedulePolicy.MAX_INTERVAL_MINUTES,
            SubscriptionSchedulePolicy.clampIntervalMinutes(999_999L),
        )
    }

    @Test
    fun plansEnqueuesAndCancellationsForDisabledAndDeletedSubscriptions() {
        val plan =
            SubscriptionSchedulePolicy.plan(
                previouslyScheduledIds = setOf("sub-keep", "sub-disabled", "sub-deleted"),
                requested =
                    listOf(
                        SubscriptionScheduleSpec("sub-keep", autoUpdate = true, intervalMinutes = 60),
                        SubscriptionScheduleSpec("sub-new", autoUpdate = true, intervalMinutes = 5),
                        SubscriptionScheduleSpec("sub-disabled", autoUpdate = false, intervalMinutes = 60),
                    ),
            )

        assertEquals(2, plan.enqueue.size)
        assertEquals("sub-keep", plan.enqueue[0].id)
        assertEquals(60L, plan.enqueue[0].intervalMinutes)
        assertEquals("sub-new", plan.enqueue[1].id)
        assertEquals(15L, plan.enqueue[1].intervalMinutes)

        assertEquals(setOf("sub-disabled", "sub-deleted"), plan.cancelIds)
        assertEquals(setOf("sub-keep", "sub-new"), plan.nextTrackedIds)
        assertTrue(SubscriptionSchedulePolicy.uniqueWorkName("abc").endsWith("abc"))
    }

    @Test
    fun liveBridgeNotifiesDetachListenerOnlyForActiveChannel() {
        val messenger =
            Proxy.newProxyInstance(
                BinaryMessenger::class.java.classLoader,
                arrayOf(BinaryMessenger::class.java),
            ) { _, _, _ -> null } as BinaryMessenger
        val ch1 = MethodChannel(messenger, SubscriptionContract.METHOD_CHANNEL)
        val ch2 = MethodChannel(messenger, SubscriptionContract.METHOD_CHANNEL)
        var detachCalls = 0
        val unregister = SubscriptionLiveBridge.addDetachListener { detachCalls++ }
        try {
            SubscriptionLiveBridge.attach(ch1)
            assertSame(ch1, SubscriptionLiveBridge.activeChannel())

            SubscriptionLiveBridge.detach(ch2)
            assertEquals(0, detachCalls)
            assertSame(ch1, SubscriptionLiveBridge.activeChannel())

            SubscriptionLiveBridge.detach(ch1)
            assertEquals(1, detachCalls)
            assertNull(SubscriptionLiveBridge.activeChannel())

            SubscriptionLiveBridge.attach(ch2)
            unregister()
            SubscriptionLiveBridge.detach(ch2)
            assertEquals(1, detachCalls)
        } finally {
            unregister()
            SubscriptionLiveBridge.detach(ch1)
            SubscriptionLiveBridge.detach(ch2)
        }
    }
}
