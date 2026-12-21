// module.h
#ifndef MODULE_H
#define MODULE_H

#ifndef HOST_NAME_MAX
#define HOST_NAME_MAX 256
#endif

#define MAX_LOG_SIZE 10000
#define MAX_BUFFER_SIZE 1024

// Event categories
#define EVENT_CONNECTIONS (1<<0)
#define EVENT_AUTH (1<<1)
#define EVENT_CONFIG (1<<2)
#define EVENT_KEYS (1<<3)
#define EVENT_OTHER (1<<4)
#define CATEGORY_USER_DEFINED_START (1 << 16) // Custom category bits

// Event format types
#define FORMAT_TEXT 0
#define FORMAT_JSON 1
#define FORMAT_CSV 2

// Event flags
#define EVENT_FAILURE 0
#define EVENT_SUCCESS 1
#define EVENT_ATTEMPT 2
#define EVENT_EXECUTE 3
#define EVENT_ERROR 4
#define EVENT_DEBUG 5

// Filter actions
#define FILTER_AUDIT     0    // Audit this command
#define FILTER_EXCLUDE   1    // Exclude from auditing

// Command result subscription modes
#define RESULT_MODE_ALL      0  // Subscribe to both success and failure events
#define RESULT_MODE_FAILURES 1  // Subscribe to failure events only (zero success overhead)

#define AUDIT_LOG_BUFFER_SIZE (1*1024*1024)   // 1MB buffer
#define AUDIT_ENTRY_MAX 4096                  // max formatted entry, incl. newline + NUL
/* audit.writer_linger_ms: when the ring empties, the writer naps
 * AUDIT_WRITER_NAP_US at a time for up to this long before its long (1 s)
 * sleep. The main thread does not signal a napping writer unless the ring
 * reaches 1/AUDIT_WAKE_FILL_DIVISOR full, so a busy server almost never
 * signals. 0 = sleep as soon as the ring is empty. */
#define AUDIT_WRITER_NAP_US 1000
#define AUDIT_WRITER_LINGER_DEFAULT 10
#define AUDIT_WRITER_LINGER_MIN 0
#define AUDIT_WRITER_LINGER_MAX 1000
#define AUDIT_WAKE_FILL_DIVISOR 4
#define AUDIT_WRITER_AWAKE 0
#define AUDIT_WRITER_ASLEEP 1
#define AUDIT_WRITER_NAPPING 2
#define AUDIT_WRITER_BACKOFF 3      /* destination down: waiting to retry */
/* audit.buffer_full_policy: what to do with an entry when the buffer is full */
#define AUDIT_BUFFER_FULL_DROP 0     /* drop it (and count it) */
#define AUDIT_BUFFER_FULL_BLOCK 1    /* main thread waits for space, then drops */
#define AUDIT_BUFFER_FULL_TIMEOUT_DEFAULT 100
#define AUDIT_BUFFER_FULL_TIMEOUT_MIN 1
#define AUDIT_BUFFER_FULL_TIMEOUT_MAX 60000
#define AUDIT_DROP_WARN_INTERVAL 10           // seconds between "buffer full" warnings

// audit.write_batch_size: most bytes the writer takes from the ring per write
#define AUDIT_WRITE_BATCH_DEFAULT (256LL * 1024)
#define AUDIT_WRITE_BATCH_MIN     (8LL * 1024)          // > largest entry
#define AUDIT_WRITE_BATCH_MAX     (64LL * 1024 * 1024)
#define AUDIT_LOG_FLUSH_INTERVAL 1000         // Flush every 1000ms

// audit.buffer_size: size of the circular buffer between the main thread and
// the log writer thread. Startup-only (immutable) config.
#define AUDIT_BUFFER_SIZE_DEFAULT (16LL * 1024 * 1024)    // 16MB
#define AUDIT_BUFFER_SIZE_MIN     (64LL * 1024)           // 64KB: well above one 4KB audit line
#define AUDIT_BUFFER_SIZE_MAX     (1024LL * 1024 * 1024)  // 1GB

// User-defined command storage
#define MAX_USER_COMMANDS 200

// module config structure
typedef struct AuditConfig {
    int enabled;
    int protocol_ready;
    int protocol;
    int format;
    int event_mask;
    int disable_payload;
    size_t max_payload_size;
    char *file_path;
    int file_fd;
    int syslog_facility;
    int syslog_priority;
    int always_audit_config;
    int ignore_internal_clients; // New flag to ignore internal clients
    int command_result_mode;        // RESULT_MODE_ALL or RESULT_MODE_FAILURES
    size_t write_batch_size;        // max bytes per writer batch (atomic access)
    int writer_linger_ms;           // audit.writer_linger_ms (atomic access)
    int buffer_full_policy;         // audit.buffer_full_policy (main thread)
    int buffer_full_timeout_ms;     // audit.buffer_full_timeout_ms (main thread)

    /* TCP-specific settings */
    char *tcp_host;
    int tcp_port;
    int tcp_timeout_ms;
    int tcp_retry_interval_ms;
    int tcp_max_retries;
    int tcp_reconnect_on_failure;
    int tcp_buffer_on_disconnect;

     /* Internal fields */
     int tcp_socket;                /* Current TCP socket, -1 if not connected */
     int tcp_connected;             /* TCP connection state */
     long long tcp_last_connect_ms; /* Last connection attempt (monotonic ms) */
     int tcp_retry_count;           /* Current retry count */
     
     /* Circular buffer: set before the writer starts, then read-only */
     char *buffer;                  /* Circular buffer for logs */
     size_t buffer_size;            /* Size of the buffer */
     /* Single producer (main thread), single consumer (writer thread):
      * monotonic byte counters, position = counter % buffer_size.
      * What each thread stores sits on a cache line of its own, so a store
      * by one thread does not evict the fields above, which the main
      * thread reads for every entry. */
     _Alignas(64) uint64_t buffer_written; /* Bytes ever queued; main thread stores */
     int producer_waiting;          /* Main thread waits for space (block policy) */
     _Alignas(64) uint64_t buffer_read;    /* Bytes ever consumed; writer stores */
     int writer_sleeping;           /* AUDIT_WRITER_AWAKE/ASLEEP/NAPPING/BACKOFF; writer stores */
     _Alignas(64) pthread_t worker_thread; /* Background worker thread */
     pthread_cond_t space_cond;     /* Writer -> main thread: space was freed */
     pthread_mutex_t buffer_mutex;  /* Buffer mutex */
     pthread_cond_t buffer_cond;    /* Buffer condition variable */
     int worker_started;            /* Worker thread created by initAuditLog */
     int shutdown_flag;             /* Signal to shutdown */
} AuditConfig;

// Define a hash table structure for client ID to username mapping
typedef struct ClientUsernameEntry {
    uint64_t client_id;
    char *username;
    char *ip_address;
    int no_audit; // indicator if the user's commands should not be logged
    int client_port;
    struct ClientUsernameEntry *next;
} ClientUsernameEntry;

typedef struct ExclusionRule {
    char *username;     // Can be NULL for IP-only rules
    char *ip_address;   // Can be NULL for username-only rules
    struct ExclusionRule *next;
} ExclusionRule;

// Structure to hold excluded usernames in a linked list
typedef struct ExcludedUsernameNode {
    char *username;
    struct ExcludedUsernameNode *next;
} ExcludedUsernameNode;

typedef struct AuditModuleCommandInfo {
    int firstkey;    // Index of first key argument
    int lastkey;     // Index of last key argument (-1 for unlimited)
    int keystep;     // Step between key arguments
    int flags;       // Command flags
    uint32_t filter_action;      // FILTER_AUDIT or FILTER_EXCLUDE
    uint32_t custom_category;    // Optional category bitmask
} AuditModuleCommandInfo;

typedef struct {
    const char *name;              // Command name for verification
    AuditModuleCommandInfo *info;  // The actual command info
} CommandTableEntry;

// Structure to hold command definitions
typedef struct {
    char *name;
    int firstkey;
    int lastkey;
    int keystep;
    int flags;
    uint32_t filter_action;      // FILTER_AUDIT or FILTER_EXCLUDE
    uint32_t custom_category;    // Optional category bitmask
    size_t hash_table_index;
} CommandDefinition;

// Prefix filter structure
typedef struct PrefixFilter {
    char *prefix;
    size_t prefix_len;
    uint32_t filter_action;      // FILTER_AUDIT or FILTER_EXCLUDE
    uint32_t custom_category;    // Optional category bitmask
    struct PrefixFilter *next;
} PrefixFilter;

// Custom category mapping
typedef struct CustomCategory {
    char *name;                  // e.g., "dangerous", "admin"
    uint32_t bitmask;           // Unique bit for this category
    struct CustomCategory *next;
} CustomCategory;

#endif // MODULE_H
