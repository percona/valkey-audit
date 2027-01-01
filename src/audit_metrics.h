// audit_metrics.h - Complete metrics header with struct definitions
#ifndef AUDIT_METRICS_H
#define AUDIT_METRICS_H

#include <stdint.h>
#include <time.h>
#include <pthread.h>
#include "valkeymodule.h"

/**
 * @file audit_metrics.h
 * @brief Minimal audit metrics tracking for Valkey audit module
 * 
 * Provides lightweight, performance-focused metrics tracking with
 * atomic operations for hot path counters and minimal memory overhead.
 */

/**
 * Protocol status enumeration
 * 
 * Represents the current status of each audit protocol (file, syslog, TCP).
 * Used to track connection health and operational state.
 */
typedef enum {
    AUDIT_STATUS_DISCONNECTED = 0,  /**< Protocol is disconnected/not active */
    AUDIT_STATUS_CONNECTED,         /**< Protocol is connected and operational */
    AUDIT_STATUS_ERROR              /**< Protocol is in error state */
} audit_status_t;

/**
 * Main metrics structure
 * 
 * Contains all audit metrics with minimal memory footprint (~100 bytes).
 * Uses atomic counters for performance-critical operations and mutex
 * only for infrequent status updates.
 */
typedef struct {
    // Core event counters (atomic for performance)
    uint64_t total_events;      /**< Total audit events processed */
    uint64_t total_errors;      /**< Total write/send errors encountered */
    uint64_t exclusion_hits;    /**< Number of events excluded by rules */
    uint64_t writer_wakeups;    /**< Times the main thread signalled the writer thread */

    // Circular buffer counters (see audit.buffer_size)
    uint64_t buffer_peak_used;      /**< Highest buffer_used seen since start/reset */
    uint64_t buffer_dropped_events; /**< Audit entries dropped because the buffer was full */
    uint64_t buffer_dropped_bytes;  /**< Bytes of those entries */

    // Counters the writer thread updates, on a cache line of their own so
    // that they do not share one with the main thread's per-entry counters
    _Alignas(64) uint64_t writer_batches; /**< Batches the writer thread wrote out */
    uint64_t file_write_errors; /**< Batches that could not be written to the audit file */
    // Entries the writer could not deliver and discarded (TCP down with
    // tcp_buffer_on_disconnect no, after giving up, or at shutdown)
    uint64_t tcp_discarded_events;
    uint64_t tcp_discarded_bytes;

    // audit.buffer_full_policy block: entries that had to wait for space,
    // and the total time the main thread spent waiting
    uint64_t buffer_full_waits;
    uint64_t buffer_full_wait_us;
    
    // Protocol status array (indexed by protocol type)
    // Index 0 = FILE, Index 1 = SYSLOG, Index 2 = TCP
    audit_status_t protocol_status[3];
    
    // Module lifecycle
    time_t start_time;          /**< Module initialization timestamp */
    
    // Thread safety for status updates (not needed for atomic counters)
    pthread_mutex_t lock;
    
} audit_metrics_t;

/**
 * Global metrics instance
 * 
 * Single global instance containing all audit metrics.
 * Accessible from any part of the audit module.
 */
extern audit_metrics_t g_metrics;

/**
 * Increment total event counter (hot path)
 * 
 * Uses atomic operation for maximum performance. Called for every
 * audit event, so must be as fast as possible.
 */
static inline void audit_metrics_inc_event(void) {
    __atomic_fetch_add(&g_metrics.total_events, 1, __ATOMIC_RELAXED);
}

/**
 * Increment error counter (error path)
 * 
 * Uses atomic operation. Called when write operations fail.
 */
static inline void audit_metrics_inc_error(void) {
    __atomic_fetch_add(&g_metrics.total_errors, 1, __ATOMIC_RELAXED);
}

/**
 * Increment exclusion counter (when rules match)
 * 
 * Uses atomic operation. Called when exclusion rules prevent auditing.
 */
static inline void audit_metrics_inc_exclusion(void) {
    __atomic_fetch_add(&g_metrics.exclusion_hits, 1, __ATOMIC_RELAXED);
}

static inline void audit_metrics_inc_writer_wakeup(void) {
    __atomic_fetch_add(&g_metrics.writer_wakeups, 1, __ATOMIC_RELAXED);
}

static inline void audit_metrics_inc_writer_batch(void) {
    __atomic_fetch_add(&g_metrics.writer_batches, 1, __ATOMIC_RELAXED);
}

/**
 * @brief Record a batch the writer thread failed to write to the audit file.
 * Also counts in total_errors.
 */
static inline void audit_metrics_file_write_error(void) {
    __atomic_fetch_add(&g_metrics.file_write_errors, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&g_metrics.total_errors, 1, __ATOMIC_RELAXED);
}

/**
 * @brief Record the buffer fill level after a write.
 * Called with buffer_mutex held, so there is a single writer; a concurrent
 * reset can at worst be overwritten by the next, still valid, peak.
 */
static inline void audit_metrics_update_buffer_peak(uint64_t used) {
    if (used > __atomic_load_n(&g_metrics.buffer_peak_used, __ATOMIC_RELAXED)) {
        __atomic_store_n(&g_metrics.buffer_peak_used, used, __ATOMIC_RELAXED);
    }
}

/**
 * @brief Record an audit entry dropped because the buffer was full.
 */
static inline void audit_metrics_buffer_drop(uint64_t bytes) {
    __atomic_fetch_add(&g_metrics.buffer_dropped_events, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&g_metrics.buffer_dropped_bytes, bytes, __ATOMIC_RELAXED);
}

/**
 * @brief Record audit entries the writer discarded because TCP was down.
 */
static inline void audit_metrics_tcp_discard(uint64_t events, uint64_t bytes) {
    __atomic_fetch_add(&g_metrics.tcp_discarded_events, events, __ATOMIC_RELAXED);
    __atomic_fetch_add(&g_metrics.tcp_discarded_bytes, bytes, __ATOMIC_RELAXED);
}

/**
 * @brief Record one wait for buffer space (block policy).
 */
static inline void audit_metrics_buffer_full_wait(uint64_t us) {
    __atomic_fetch_add(&g_metrics.buffer_full_waits, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&g_metrics.buffer_full_wait_us, us, __ATOMIC_RELAXED);
}

/**
 * Initialize metrics system
 * 
 * Must be called during module initialization. Sets up the global
 * metrics structure and initializes synchronization primitives.
 */
void audit_metrics_init(void);

/**
 * Cleanup metrics system
 * 
 * Should be called during module unload. Cleans up synchronization
 * primitives and resets the metrics structure.
 */
void audit_metrics_destroy(void);

/**
 * Update protocol status
 * 
 * Updates the status of a specific protocol. Uses mutex since this
 * is called infrequently (only on status changes).
 * 
 * @param protocol Protocol index (0=file, 1=syslog, 2=tcp)
 * @param status New status for the protocol
 */
void audit_metrics_set_status(int protocol, audit_status_t status);

/**
 * Reset all counters
 * 
 * Resets event counters while preserving protocol status and
 * restarting the uptime timer. Used by optional reset command.
 */
void audit_metrics_reset(void);

int audit_metrics_register_info(ValkeyModuleCtx *ctx);

void AuditInfoFunc(ValkeyModuleInfoCtx *ctx, int for_crash_report);

int AuditStatsResetCommand(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc);

#endif // AUDIT_METRICS_H
