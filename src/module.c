#include "valkeymodule.h"
#include "common.h"
#include "module.h"
#include "version.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <ctype.h>
#include <string.h>
#include <syslog.h>
#include <stdarg.h>
#include <fcntl.h>
#include <time.h>
#include <sys/time.h>
#include <unistd.h>
#include <pthread.h>
#include <errno.h>
#include <limits.h>
/* for TCP */
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
/* for metrics */
#include "audit_metrics.h"

static char server_hostname[HOST_NAME_MAX];
static int loglevel_debug = 0;

static AuditConfig config = {
    .enabled = 1,
    .protocol_ready = 0,
    .protocol = AUDIT_PROTOCOL_FILE,
    .format = FORMAT_TEXT,
    .event_mask = EVENT_CONNECTIONS | EVENT_AUTH | EVENT_CONFIG | EVENT_KEYS | EVENT_OTHER,
    .disable_payload = 0,
    .max_payload_size = 1024,
    .file_path = "audit.log",
    .syslog_facility = LOG_LOCAL0,
    .syslog_priority = LOG_NOTICE,
    .always_audit_config = 0,  /* Explicitly initialize to 0 */

    /* Initialize fields that require runtime allocation to NULL/default values */
    .buffer = NULL,
    .buffer_size = AUDIT_BUFFER_SIZE_DEFAULT,  /* audit.buffer_size; buffer allocated after LoadConfigs */
    .buffer_written = 0,
    .buffer_read = 0,
    .writer_sleeping = 0,
    .file_fd = -1,
    .tcp_socket = -1,
    .tcp_connected = 0,
    .tcp_retry_count = 0,
    .worker_started = 0,
    .shutdown_flag = 0,
    .ignore_internal_clients = 1,
    .command_result_mode = RESULT_MODE_FAILURES,
    .write_batch_size = AUDIT_WRITE_BATCH_DEFAULT,
    .writer_linger_ms = AUDIT_WRITER_LINGER_DEFAULT,
    .buffer_full_policy = AUDIT_BUFFER_FULL_DROP,
    .buffer_full_timeout_ms = AUDIT_BUFFER_FULL_TIMEOUT_DEFAULT
};

// Forward declarations
static void *auditLogWorker(void *arg);
static int connectTcp(void);
static void closeTcp(void);
static size_t circularBufferWrite(const char *data, size_t len);
static int circularBufferSegments(uint64_t pos, size_t len, struct iovec iov[2]);
static size_t wholeEntriesSegments(struct iovec iov[2], int *iovcnt);
/* What writeBatch did with a batch: `sent` bytes were handed to the
 * destination; if fewer than the whole batch, keep_rest says whether the
 * rest stays in the ring for a retry (1) or is discarded (0). */
typedef struct {
    size_t sent;
    int keep_rest;
} BatchResult;
static int writevToTcp(struct iovec *iov, int iovcnt, size_t *sent);
static BatchResult writeBatch(struct iovec *iov, int iovcnt, size_t len);
static size_t wholeEntriesPrefix(uint64_t pos, size_t len);
static uint64_t countEntries(uint64_t pos, size_t len);
static void writerBackoff(void);
static inline size_t ringUsed(void);

static ClientUsernameEntry *username_hash[USERNAME_HASH_SIZE] = {0};

// Global head of the linked list for excluded usernames
static ExclusionRule *exclusion_rules_head = NULL;

// Hash function for the command lookup
static unsigned long hash_commands(const char *str, size_t len) {
    const unsigned long FNV_PRIME = 0x01000193;
    const unsigned long FNV_OFFSET_BASIS = 0x811c9dc5;
    
    unsigned long hash = FNV_OFFSET_BASIS;
    for (size_t i = 0; i < len; i++) {
        hash ^= (unsigned char)str[i];
        hash *= FNV_PRIME;
    }
    return hash;
}

// Static definition of command info cache 
static AuditModuleCommandInfo *last_cmd_info = NULL;
static char last_cmd_name[64] = "";
static size_t last_cmd_len = 0;

static bool command_table_initialized = false;

static CommandDefinition theCommands[] = {
    /* String commands */
    {"set", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"setnx", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"setex", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"psetex", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"get", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"getex", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"getdel", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"getset", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"mget", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"mset", 1, -1, 2, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"msetnx", 1, -1, 2, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"append", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"strlen", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"incr", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"incrby", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"incrbyfloat", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"decr", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"decrby", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"setrange", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"getrange", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    /* Hash commands */
    {"hset", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"hsetnx", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"hget", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"hmset", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"hmget", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"hgetall", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"hdel", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"hlen", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"hexists", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"hkeys", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"hvals", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"hincrby", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"hincrbyfloat", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"hscan", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"hstrlen", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    /* List commands */
    {"lpush", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"rpush", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"lpop", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"rpop", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"llen", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"lindex", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"lrange", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"ltrim", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"lset", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"linsert", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"lrem", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"lpushx", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"rpushx", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"blpop", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"brpop", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"brpoplpush", 1, 2, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"rpoplpush", 1, 2, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    /* Set commands */
    {"sadd", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"srem", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"smembers", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"sismember", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"scard", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"spop", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"srandmember", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"smove", 1, 2, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"sscan", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"smismember", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    /* Sorted Set commands */
    {"zadd", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zrem", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zrange", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zcard", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zrevrange", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zrangebyscore", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zrevrangebyscore", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zcount", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zrank", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zrevrank", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zscore", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zincrby", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zremrangebyrank", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zremrangebyscore", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zremrangebylex", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zrangebylex", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zrevrangebylex", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zlexcount", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zscan", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zpopmin", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zpopmax", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"bzpopmin", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"bzpopmax", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    /* Key space commands */
    {"del", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"exists", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"expire", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"pexpire", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"expireat", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"pexpireat", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"ttl", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"pttl", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"type", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"rename", 1, 2, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"renamenx", 1, 2, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"persist", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"dump", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"restore", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"touch", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"unlink", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"copy", 1, 2, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"move", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"object", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"expiretime", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"pexpiretime", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    /* Multi-key operations */
    {"sunion", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"sinter", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"sdiff", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"sunionstore", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"sinterstore", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"sdiffstore", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    /* Sorted set multi-key operations */
    {"zunionstore", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"zinterstore", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    /* Bit operations */
    {"setbit", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"getbit", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"bitcount", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"bitpos", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"bitfield", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    /* HyperLogLog commands */
    {"pfadd", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"pfcount", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"pfmerge", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    /* Geo commands */
    {"geoadd", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"geodist", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"geohash", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"geopos", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"georadius", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"georadiusbymember", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"geosearch", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"geosearchstore", 1, 2, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    /* Stream commands */
    {"xadd", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"xrange", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"xrevrange", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"xlen", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"xread", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"xreadgroup", 1, -1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"xgroup", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"xack", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"xclaim", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"xautoclaim", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"xpending", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"xinfo", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"xdel", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    {"xtrim", 1, 1, 1, 0, FILTER_AUDIT, EVENT_KEYS, 0},
    /* for fast command comparison*/
    {"auth", 0, 0, 0, 0, FILTER_AUDIT, EVENT_AUTH, 0},
    {"config", 0, 0, 0, 0, FILTER_AUDIT, EVENT_CONFIG, 0},
    /* End marker */
    {NULL, 0, 0, 0, 0, 0, 0, 0}
};

#define MAX_PREFIX_LENGTH 32
static PrefixFilter *prefix_filters_by_length[MAX_PREFIX_LENGTH + 1] = {0};
static int prefix_filter_count = 0;

// Custom category definitions
static CustomCategory *custom_categories_head = NULL;
static uint32_t next_category_bit = CATEGORY_USER_DEFINED_START;

// User-defined commands
static CommandDefinition *user_commands[MAX_USER_COMMANDS] = {0};
static CommandTableEntry command_info_table[COMMAND_TABLE_SIZE];
int commands_added = 0;
static int user_command_count = 0;

static AuditRuntimeStats audit_filter_stats = {0};

// Get current monotonic timestamp in milliseconds
mstime_t getMonotonicMs(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ts.tv_sec * 1000) + (ts.tv_nsec / 1000000);
}

// Get current timestamp in milliseconds using CLOCK_REALTIME to match ACL LOG
mstime_t getCurrentTimestampMs() {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        return (mstime_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    } else {
        // Fallback to time() * 1000 if clock_gettime fails
        return (mstime_t)time(NULL) * 1000;
    }
}

// helper functions for IP validation
int isValidIPv4(const char *ip) {
    if (ip == NULL || *ip == '\0') return 0;
    
    // IPv4 address must be in format x.x.x.x where x is 0-255
    unsigned int a, b, c, d;
    char extra; // To detect any extra characters
    
    int result = sscanf(ip, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra);
    
    // Check if we got exactly 4 numbers and nothing else
    if (result != 4) return 0;
    
    // Check if each number is in range 0-255
    if (a > 255 || b > 255 || c > 255 || d > 255) return 0;
    
    return 1;
}

int isValidIPv6(const char *ip) {
    if (ip == NULL || *ip == '\0') return 0;
    
    // Basic validation for IPv6
    // More comprehensive validation would check for proper formatting
    // of hexadecimal groups and compressed notation
    
    // Check for presence of colons (at least 2 for IPv6)
    int colons = 0;
    const char *ptr = ip;
    while (*ptr) {
        if (*ptr == ':') colons++;
        // IPv6 only allows hexadecimal digits and colons
        else if (!((*ptr >= '0' && *ptr <= '9') || 
                  (*ptr >= 'a' && *ptr <= 'f') || 
                  (*ptr >= 'A' && *ptr <= 'F'))) {
            return 0;
        }
        ptr++;
    }
    
    // IPv6 needs at least 2 colons
    if (colons < 2) return 0;
    
    return 1;
}

int isValidIP(const char *ip) {
    if (ip == NULL || *ip == '\0') return 0;
    
    // Check for IPv4
    if (isValidIPv4(ip)) return 1;
    
    // Check for IPv6
    if (isValidIPv6(ip)) return 1;
    
    return 0;
}

AuditModuleCommandInfo* ValkeyModule_GetCommandInfo(const char *cmd_name, size_t cmd_len) {
    if (cmd_name == NULL || cmd_len == 0) {
        return NULL;
    }

    // Convert to lowercase for hashing (use stack buffer for performance)
    char lower_cmd[64];
    char *cmd_to_hash;
    
    if (cmd_len < sizeof(lower_cmd)) {
        // Fast path: use stack buffer
        for (size_t i = 0; i < cmd_len; i++) {
            lower_cmd[i] = tolower(cmd_name[i]);
        }
        lower_cmd[cmd_len] = '\0';
        cmd_to_hash = lower_cmd;
    } else {
        // Slow path: very long command names (rare)
        cmd_to_hash = ValkeyModule_Alloc(cmd_len + 1);
        for (size_t i = 0; i < cmd_len; i++) {
            cmd_to_hash[i] = tolower(cmd_name[i]);
        }
        cmd_to_hash[cmd_len] = '\0';
    }

    // Check if we can return the cached command info
    if (last_cmd_info != NULL &&
        last_cmd_len == cmd_len &&
        strncasecmp(last_cmd_name, cmd_to_hash, cmd_len) == 0) {
        if (cmd_len >= sizeof(lower_cmd)) {
            ValkeyModule_Free(cmd_to_hash);
        }
        return last_cmd_info;
    }

    // Initialize the command table if not already done
    if (!command_table_initialized) {
        //DBG fprintf(stderr, "AUDIT INIT DEBUG | Starting command table initialization...\n");
        // Clear command table
        memset(command_info_table, 0, sizeof(command_info_table));
        
        // Fill command table
        for (int i = 0; theCommands[i].name != NULL; i++) {
            const char *cmd_str = theCommands[i].name;
            size_t cmd_str_len = strlen(cmd_str);
            
            // Use FNV-1a hash function
            unsigned long hash = hash_commands(cmd_str, cmd_str_len) % COMMAND_TABLE_SIZE;
            
            // Handle potential collisions with linear probing
            size_t index = hash;
            size_t start_index = index;
            
            while (command_info_table[index].name != NULL) {  // Check .name not the whole entry
                index = (index + 1) % COMMAND_TABLE_SIZE;
                if (index == start_index) {
                    fprintf(stderr, "Command table is full during initialization\n");
                    exit(EXIT_FAILURE);
                }
            }
            
            // Create and store command info
            AuditModuleCommandInfo *info = ValkeyModule_Alloc(sizeof(AuditModuleCommandInfo));
            if (info == NULL) {
                perror("Failed to allocate memory for command info");
                exit(EXIT_FAILURE);
            }
            
            info->firstkey = theCommands[i].firstkey;
            info->lastkey = theCommands[i].lastkey;
            info->keystep = theCommands[i].keystep;
            info->flags = theCommands[i].flags;
            info->filter_action = theCommands[i].filter_action;
            info->custom_category = theCommands[i].custom_category;
            
            // Store BOTH name and info
            command_info_table[index].name = cmd_str;   // Store the name for verification
            command_info_table[index].info = info;      // Store the info
            commands_added++;
        }
        command_table_initialized = true;
        //DBGfprintf(stderr, "AUDIT INIT DEBUG | Finished initialization. Total commands added: %d.\n", commands_added);
    }

    // Lookup the command in the hash table
    unsigned long hash = hash_commands(cmd_to_hash, cmd_len) % COMMAND_TABLE_SIZE;
    size_t index = hash;
    size_t start_index = index;
    //DBG fprintf(stderr, "AUDIT LOOKUP DEBUG | Probing for: %.*s at initial index: %zu\n", (int)cmd_len, cmd_to_hash, index);

    do {
        if (command_info_table[index].name != NULL) {
            // Compare with lowercase (command_info_table[index].name is already lowercase)
            size_t entry_name_len = strlen(command_info_table[index].name);
            if (entry_name_len == cmd_len && 
                strncmp(cmd_to_hash, command_info_table[index].name, cmd_len) == 0) {  // Use strncmp not strncasecmp
                // Found it!
                last_cmd_info = command_info_table[index].info;
                snprintf(last_cmd_name, sizeof(last_cmd_name), "%s", cmd_to_hash);
                last_cmd_name[sizeof(last_cmd_name) - 1] = '\0';
                last_cmd_len = cmd_len;
                
                // Free if we allocated
                if (cmd_len >= sizeof(lower_cmd)) {
                    ValkeyModule_Free(cmd_to_hash);
                }
                return last_cmd_info;
            }
        } else {
            break;  // Empty slot
        }
        
        index = (index + 1) % COMMAND_TABLE_SIZE;
    } while (index != start_index);

    // Cleanup if we allocated
    if (cmd_len >= sizeof(lower_cmd)) {
        ValkeyModule_Free(cmd_to_hash);
    }

    // Command not found
    return NULL;
}

// Get the built-in category for a command by looking it up in theCommands array
// Returns the category bitmask (e.g., EVENT_KEYS, EVENT_CONFIG, EVENT_AUTH, EVENT_OTHER)
// Returns 0 if command not found
static uint32_t getBuiltinCategoryForCommand(const char *cmd_str, size_t cmd_len) {
    if (cmd_str == NULL || cmd_len == 0) {
        return 0;
    }
    
    // Search through the static command definitions
    for (int i = 0; theCommands[i].name != NULL; i++) {
        // Compare command names case-insensitively
        if (strlen(theCommands[i].name) == cmd_len && 
            strncasecmp(theCommands[i].name, cmd_str, cmd_len) == 0) {
            // Return the custom_category field which holds the built-in category
            return theCommands[i].custom_category;
        }
    }
    
    // Command not found in built-in commands
    return 0;
}

// Timed waits use the monotonic clock, so a step of the wall clock (NTP,
// date -s) cannot stretch a wait: on CLOCK_REALTIME, setting the clock back
// N seconds makes a wait in progress last N seconds longer.
static void auditCondInit(pthread_cond_t *cond) {
#if defined(__APPLE__)
    pthread_cond_init(cond, NULL);      /* waits are relative, see below */
#else
    pthread_condattr_t attr;
    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    pthread_cond_init(cond, &attr);
    pthread_condattr_destroy(&attr);
#endif
}

// Wait on a condition variable made by auditCondInit, with its mutex held,
// for at most usec microseconds.
static void auditCondWaitUs(pthread_cond_t *cond, pthread_mutex_t *mutex, long usec) {
    struct timespec ts;
#if defined(__APPLE__)
    /* macOS has no pthread_condattr_setclock; relative waits do not follow
     * the wall clock */
    ts.tv_sec = usec / 1000000;
    ts.tv_nsec = (usec % 1000000) * 1000L;
    pthread_cond_timedwait_relative_np(cond, mutex, &ts);
#else
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += usec / 1000000;
    ts.tv_nsec += (usec % 1000000) * 1000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }
    pthread_cond_timedwait(cond, mutex, &ts);
#endif
}

// Rate limit for warnings: true on the first call, then at most once every
// interval_s seconds (monotonic clock). *last_ms starts at 0.
static int auditWarningDue(mstime_t *last_ms, int interval_s) {
    mstime_t now = getMonotonicMs();
    if (*last_ms != 0 && now - *last_ms < (mstime_t)interval_s * 1000) {
        return 0;
    }
    *last_ms = now;
    return 1;
}

// Helper functions for formatting and writing audit logs
int initAuditLog(AuditConfig *config) {
    /* Initialize mutexes and condition variables */
    pthread_mutex_init(&config->buffer_mutex, NULL);
    auditCondInit(&config->buffer_cond);
    auditCondInit(&config->space_cond);
    
    /* Allocate buffer (ValkeyModule_Alloc does not return NULL: it stops the
     * server when out of memory) */
    config->buffer = ValkeyModule_Alloc(config->buffer_size);

    /* Start worker thread */
    if (pthread_create(&config->worker_thread, NULL, auditLogWorker, config) != 0) {
        fprintf(stderr, "Failed to create audit log worker thread\n");
        ValkeyModule_Free(config->buffer);
        config->buffer = NULL;
        pthread_cond_destroy(&config->buffer_cond);
        pthread_cond_destroy(&config->space_cond);
        pthread_mutex_destroy(&config->buffer_mutex);
        return -1;
    }
    config->worker_started = 1;

    return 0;
}

void shutdownAuditLog(void) {
    /* Stop the worker thread, if initAuditLog started one, and free what
     * only it uses */
    if (config.worker_started) {
        pthread_mutex_lock(&config.buffer_mutex);
        __atomic_store_n(&config.shutdown_flag, 1, __ATOMIC_SEQ_CST);
        pthread_cond_signal(&config.buffer_cond);
        pthread_mutex_unlock(&config.buffer_mutex);
        pthread_join(config.worker_thread, NULL);
        config.worker_started = 0;

        pthread_mutex_destroy(&config.buffer_mutex);
        pthread_cond_destroy(&config.buffer_cond);
        pthread_cond_destroy(&config.space_cond);
    }
    
    /* Clean up resources */
    if (config.file_fd != -1) {
        close(config.file_fd);
        config.file_fd = -1;
    }
    
    if (config.protocol == AUDIT_PROTOCOL_SYSLOG) {
        closelog();
    }
    
    if (config.tcp_socket != -1) {
        closeTcp();
    }
    
    if (config.buffer) {
        ValkeyModule_Free(config.buffer);
        config.buffer = NULL;
    }
    
    if (config.file_path) {
        ValkeyModule_Free(config.file_path);
        config.file_path = NULL;
    }
    
    if (config.tcp_host) {
        ValkeyModule_Free(config.tcp_host);
        config.tcp_host = NULL;
    }
}

// Worker thread function
static void *auditLogWorker(void *arg) {
    VALKEYMODULE_NOT_USED(arg);

    #ifdef __linux__
        if (pthread_setname_np(pthread_self(), "audit_logging") != 0) {
        // Non-fatal, just log warning
        fprintf(stderr, "Warning: Could not set thread name\n");
    }
    #elif defined(__APPLE__)
        pthread_setname_np("audit_logging");
    #elif defined(__FreeBSD__)
        // FreeBSD version
        pthread_set_name_np(pthread_self(), "audit_logging");
    #endif

    int idle_naps = 0;

    while (1) {
        struct iovec iov[2];
        int iovcnt;
        uint64_t read_pos = __atomic_load_n(&config.buffer_read, __ATOMIC_RELAXED);
        size_t used = (size_t)(__atomic_load_n(&config.buffer_written, __ATOMIC_ACQUIRE) - read_pos);

        if (used == 0) {
            if (__atomic_load_n(&config.shutdown_flag, __ATOMIC_SEQ_CST)) {
                break;
            }
            /* Linger first: short naps the main thread does not interrupt
             * (unless the ring fills up), so a steady stream of entries is
             * picked up by the nap timer instead of a signal per burst.
             * Only after audit.writer_linger_ms of idle naps do we sleep
             * until signalled, with a 1 s backstop.
             *
             * Say how we are going to wait, then look again. The main
             * thread publishes bytes and then reads writer_sleeping, both
             * SEQ_CST, so at least one side sees the other: either we see
             * the new bytes here, or it sees the flag and may signal.
             * Holding buffer_mutex from the check to the wait means that
             * signal cannot arrive in between. */
            int linger_naps = __atomic_load_n(&config.writer_linger_ms, __ATOMIC_RELAXED) *
                              1000 / AUDIT_WRITER_NAP_US;
            int napping = idle_naps < linger_naps;
            pthread_mutex_lock(&config.buffer_mutex);
            __atomic_store_n(&config.writer_sleeping,
                             napping ? AUDIT_WRITER_NAPPING : AUDIT_WRITER_ASLEEP,
                             __ATOMIC_SEQ_CST);
            if (__atomic_load_n(&config.buffer_written, __ATOMIC_SEQ_CST) == read_pos &&
                !__atomic_load_n(&config.shutdown_flag, __ATOMIC_SEQ_CST)) {
                auditCondWaitUs(&config.buffer_cond, &config.buffer_mutex,
                                napping ? AUDIT_WRITER_NAP_US : 1000000L);
            }
            __atomic_store_n(&config.writer_sleeping, AUDIT_WRITER_AWAKE, __ATOMIC_SEQ_CST);
            pthread_mutex_unlock(&config.buffer_mutex);
            if (napping) {
                idle_naps++;
            }
            continue;
        }
        idle_naps = 0;

        /* Take the backlog, up to audit.write_batch_size, as whole entries,
         * and write it straight from the ring: the main thread only writes
         * into free space, and [read_pos, read_pos + batch_len) stays ours
         * until buffer_read moves past it below. */
        size_t batch_max = __atomic_load_n(&config.write_batch_size, __ATOMIC_RELAXED);
        size_t batch_len = used < batch_max ? used : batch_max;
        iovcnt = circularBufferSegments(read_pos, batch_len, iov);
        batch_len = wholeEntriesSegments(iov, &iovcnt);

        BatchResult res = writeBatch(iov, iovcnt, batch_len);
        audit_metrics_inc_writer_batch();

        size_t consume = batch_len;
        if (res.sent < batch_len) {
            /* Only whole entries count as delivered; a partly sent entry is
             * sent again whole (the receiver may see its first part twice). */
            size_t delivered = wholeEntriesPrefix(read_pos, res.sent);
            int shutting_down = __atomic_load_n(&config.shutdown_flag, __ATOMIC_SEQ_CST);
            if (res.keep_rest && !shutting_down) {
                consume = delivered;
            } else {
                size_t lost = batch_len - delivered;
                audit_metrics_tcp_discard(countEntries(read_pos + delivered, lost), lost);
                audit_metrics_inc_error();
                if (shutting_down && res.keep_rest) {
                    /* Destination still down at shutdown: give up on the rest. */
                    size_t rest = ringUsed() - batch_len;
                    audit_metrics_tcp_discard(countEntries(read_pos + batch_len, rest), rest);
                    consume = batch_len + rest;
                    fprintf(stderr, "Audit: TCP destination down at shutdown, "
                            "discarding %zu undelivered bytes\n", lost + rest);
                }
            }
        }

        /* Hand the space back only after the bytes have been written. */
        if (consume > 0) {
            /* SEQ_CST pairs with the main thread's store to producer_waiting
             * (see waitForBufferSpace): either it sees the space, or we see
             * it waiting and signal. */
            __atomic_store_n(&config.buffer_read, read_pos + consume, __ATOMIC_SEQ_CST);
            if (__atomic_load_n(&config.producer_waiting, __ATOMIC_SEQ_CST)) {
                pthread_mutex_lock(&config.buffer_mutex);
                pthread_cond_signal(&config.space_cond);
                pthread_mutex_unlock(&config.buffer_mutex);
            }
        }
        if (consume < batch_len) {
            writerBackoff();        /* destination down: wait for the next retry */
        }
    }

    return NULL;
}

// Wait until the next TCP connect attempt is due, or shutdown. The main
// thread does not signal the writer in this state: new entries cannot be
// delivered before then anyway, so an outage costs the main thread nothing.
static void writerBackoff(void) {
    long long wait_ms = config.tcp_last_connect_ms + config.tcp_retry_interval_ms - getMonotonicMs();
    if (wait_ms < 1) {
        wait_ms = 1;
    }
    pthread_mutex_lock(&config.buffer_mutex);
    __atomic_store_n(&config.writer_sleeping, AUDIT_WRITER_BACKOFF, __ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&config.shutdown_flag, __ATOMIC_SEQ_CST)) {
        auditCondWaitUs(&config.buffer_cond, &config.buffer_mutex, (long)wait_ms * 1000L);
    }
    __atomic_store_n(&config.writer_sleeping, AUDIT_WRITER_AWAKE, __ATOMIC_SEQ_CST);
    pthread_mutex_unlock(&config.buffer_mutex);
}

// Write all of iov to fd, retrying on EINTR and short writes.
static int writevAll(int fd, struct iovec *iov, int iovcnt) {
    while (iovcnt > 0) {
        ssize_t n = writev(fd, iov, iovcnt);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        while (iovcnt > 0 && (size_t)n >= iov[0].iov_len) {
            n -= (ssize_t)iov[0].iov_len;
            iov++;
            iovcnt--;
        }
        if (iovcnt > 0) {
            iov[0].iov_base = (char *)iov[0].iov_base + n;
            iov[0].iov_len -= (size_t)n;
        }
    }
    return 0;
}

// Send one line (without its newline) to syslog.
static void syslogLine(const char *line, size_t len) {
    syslog(config.syslog_priority | config.syslog_facility, "%.*s", (int)len, line);
}

// Send every line in the segments to syslog, one message per line. A line
// that wraps from the end of the ring to its start is copied once.
static void syslogSegments(struct iovec *iov, int iovcnt) {
    char wrapped[AUDIT_ENTRY_MAX];
    size_t carry = 0;                       /* bytes of a wrapped line in `wrapped` */

    for (int s = 0; s < iovcnt; s++) {
        const char *p = iov[s].iov_base;
        const char *end = p + iov[s].iov_len;
        while (p < end) {
            const char *nl = memchr(p, '\n', (size_t)(end - p));
            size_t len = nl ? (size_t)(nl - p) : (size_t)(end - p);
            if (carry > 0 || (!nl && s + 1 < iovcnt)) {
                /* Part of a line that continues in the next segment */
                size_t room = sizeof(wrapped) - carry;
                size_t take = len < room ? len : room;
                memcpy(wrapped + carry, p, take);
                carry += take;
                if (nl) {
                    syslogLine(wrapped, carry);
                    carry = 0;
                }
            } else {
                syslogLine(p, len);
            }
            p += len + (nl ? 1 : 0);
        }
    }
    if (carry > 0) {
        syslogLine(wrapped, carry);         /* final line without newline */
    }
}

// A failed write to the audit file loses that batch. Count it, show the
// file as in error in INFO, and warn in the server log on the first failure
// and then at most every AUDIT_DROP_WARN_INTERVAL seconds, instead of once
// per batch. Writer thread only.
static void noteFileWrite(int ok) {
    static int failing = 0;
    static mstime_t last_warning = 0;
    static uint64_t failures_since = 0;

    if (ok) {
        if (failing) {
            failing = 0;
            audit_metrics_set_status(AUDIT_PROTOCOL_FILE, AUDIT_STATUS_CONNECTED);
        }
        return;
    }
    int err = errno;
    audit_metrics_file_write_error();
    failures_since++;
    if (!failing) {
        failing = 1;
        audit_metrics_set_status(AUDIT_PROTOCOL_FILE, AUDIT_STATUS_ERROR);
    }
    if (auditWarningDue(&last_warning, AUDIT_DROP_WARN_INTERVAL)) {
        ValkeyModule_Log(NULL, "warning",
            "Audit: writing to the audit log file failed: %s (%llu failed writes "
            "since the last warning); the audit entries in them are lost. "
            "INFO audit shows file_write_errors.",
            strerror(err), (unsigned long long)failures_since);
        failures_since = 0;
    }
}

// Has the module stopped trying to reconnect (tcp_reconnect_on_failure no
// and tcp_max_retries used up)? Mirrors the check in connectTcp().
static int tcpGaveUp(void) {
    return !config.tcp_reconnect_on_failure && config.tcp_max_retries > 0 &&
           config.tcp_retry_count >= config.tcp_max_retries;
}

// Did the receiver close the connection? Checked before each batch, so a
// closed connection is noticed before data is written into it and lost.
static int tcpPeerClosed(void) {
    struct pollfd pfd;
    pfd.fd = config.tcp_socket;
    pfd.events = POLLIN;
#ifdef POLLRDHUP
    pfd.events |= POLLRDHUP;
#endif
    pfd.revents = 0;
    if (poll(&pfd, 1, 0) <= 0) {
        return 0;
    }
    short closed = POLLERR | POLLHUP;
#ifdef POLLRDHUP
    closed |= POLLRDHUP;
#endif
    if (pfd.revents & closed) {
        return 1;
    }
    if (pfd.revents & POLLIN) {
        char c;
        ssize_t n = recv(config.tcp_socket, &c, 1, MSG_PEEK | MSG_DONTWAIT);
        return n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR);
    }
    return 0;
}

// Connect if not connected and an attempt is due.
static void tcpMaybeConnect(void) {
    long long now = getMonotonicMs();
    if (config.tcp_last_connect_ms != 0 &&
        now - config.tcp_last_connect_ms < config.tcp_retry_interval_ms) {
        return;
    }
    config.tcp_last_connect_ms = now;
    if (connectTcp() == 0) {
        config.tcp_connected = 1;
        config.tcp_retry_count = 0;
    } else {
        config.tcp_retry_count++;
    }
}

// Write one batch to the configured destination. Runs on the writer thread.
static BatchResult writeBatch(struct iovec *iov, int iovcnt, size_t len) {
    BatchResult res = { len, 0 };
    if (len == 0) {
        return res;
    }
    switch (config.protocol) {
        case AUDIT_PROTOCOL_FILE:
            if (config.file_fd != -1) {
                noteFileWrite(writevAll(config.file_fd, iov, iovcnt) == 0);
            }
            break;

        case AUDIT_PROTOCOL_SYSLOG:
            syslogSegments(iov, iovcnt);
            break;

        case AUDIT_PROTOCOL_TCP:
            if (config.tcp_connected && tcpPeerClosed()) {
                fprintf(stderr, "TCP audit server %s:%d closed the connection\n",
                        config.tcp_host, config.tcp_port);
                closeTcp();
            }
            if (!config.tcp_connected) {
                tcpMaybeConnect();
            }
            if (config.tcp_connected) {
                size_t sent = 0;
                if (writevToTcp(iov, iovcnt, &sent) == 0) {
                    return res;
                }
                closeTcp();
                res.sent = sent;
            } else {
                res.sent = 0;
            }
            /* Not (all) delivered: keep the rest for the next connection,
             * unless buffering is off or the module has given up. */
            res.keep_rest = config.tcp_buffer_on_disconnect && !tcpGaveUp();
            break;
    }
    return res;
}

// Connect to TCP server
static int connectTcp(void) {
    struct addrinfo hints, *servinfo, *p;
    int sockfd = -1;
    int rv;
    char port_str[16];
    
    /* Check if we've exceeded retry limit */
    if (config.tcp_max_retries > 0 && config.tcp_retry_count >= config.tcp_max_retries) {
        if (!config.tcp_reconnect_on_failure) {
            fprintf(stderr, "TCP connection failed after %d attempts, giving up\n", config.tcp_retry_count);
            audit_metrics_inc_error();
            audit_metrics_set_status(AUDIT_PROTOCOL_TCP, AUDIT_STATUS_ERROR);
            return -1;
        }
        /* Reset retry count if we're configured to keep trying */
        config.tcp_retry_count = 0;
    }
    
    snprintf(port_str, sizeof(port_str), "%d", config.tcp_port);
    
    /* Set up address info */
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;     /* Allow IPv4 or IPv6 */
    hints.ai_socktype = SOCK_STREAM; /* TCP socket */
    
    /* Get address info */
    if ((rv = getaddrinfo(config.tcp_host, port_str, &hints, &servinfo)) != 0) {
        fprintf(stderr, "getaddrinfo failed: %s\n", gai_strerror(rv));
        audit_metrics_inc_error();
        audit_metrics_set_status(AUDIT_PROTOCOL_TCP, AUDIT_STATUS_ERROR);
        return -1;
    }
    
    /* Loop through all results and connect to first available */
    for (p = servinfo; p != NULL; p = p->ai_next) {
        if ((sockfd = socket(p->ai_family, p->ai_socktype, p->ai_protocol)) == -1) {
            continue;
        }
        
        /* Set socket to non-blocking for timeout support */
        int flags = fcntl(sockfd, F_GETFL, 0);
        fcntl(sockfd, F_SETFL, flags | O_NONBLOCK);
        
        /* Attempt connection */
        if (connect(sockfd, p->ai_addr, p->ai_addrlen) == -1) {
            if (errno != EINPROGRESS) {
                close(sockfd);
                sockfd = -1;
                continue;
            }
            
            /* Wait for connection with timeout */
            struct pollfd pfd;
            pfd.fd = sockfd;
            pfd.events = POLLOUT;
            
            int poll_result = poll(&pfd, 1, config.tcp_timeout_ms);
            
            if (poll_result <= 0) {
                if (poll_result == 0) {
                    fprintf(stderr, "TCP connection timeout to %s:%d\n", config.tcp_host, config.tcp_port);
                }

                /* Timeout or error */
                close(sockfd);
                sockfd = -1;
                continue;
            }
            
            /* Check if connection succeeded */
            int error;
            socklen_t len = sizeof(error);
            if (getsockopt(sockfd, SOL_SOCKET, SO_ERROR, &error, &len) < 0 || error) {
                close(sockfd);
                sockfd = -1;
                continue;
            }
        }
        
        /* Set back to blocking mode */
        fcntl(sockfd, F_SETFL, flags);
        
        /* Connection successful */
        config.tcp_socket = sockfd;
        fprintf(stderr, "Connected to TCP audit server %s:%d\n", config.tcp_host, config.tcp_port);
        
        audit_metrics_set_status(AUDIT_PROTOCOL_TCP, AUDIT_STATUS_CONNECTED);
        
        freeaddrinfo(servinfo);
        return 0;
    }
    
    /* Failed to connect to any address */
    fprintf(stderr, "Failed to connect to TCP audit server %s:%d\n", config.tcp_host, config.tcp_port);

    audit_metrics_inc_error();
    audit_metrics_set_status(AUDIT_PROTOCOL_TCP, AUDIT_STATUS_ERROR);

    freeaddrinfo(servinfo);
    return -1;
}

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

// Send a batch to the TCP connection. *sent is set to the bytes the kernel
// accepted, also when the send fails part way.
static int writevToTcp(struct iovec *iov, int iovcnt, size_t *sent) {
    *sent = 0;
    if (config.tcp_socket == -1) {
        audit_metrics_set_status(AUDIT_PROTOCOL_TCP, AUDIT_STATUS_DISCONNECTED);
        return -1;
    }

    struct timeval timeout;
    timeout.tv_sec = config.tcp_timeout_ms / 1000;
    timeout.tv_usec = (config.tcp_timeout_ms % 1000) * 1000;
    setsockopt(config.tcp_socket, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    while (iovcnt > 0) {
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = iov;
        msg.msg_iovlen = iovcnt;
        ssize_t n = sendmsg(config.tcp_socket, &msg, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            fprintf(stderr, "TCP send error: %s\n", n < 0 ? strerror(errno) : "no progress");
            audit_metrics_inc_error();
            audit_metrics_set_status(AUDIT_PROTOCOL_TCP, AUDIT_STATUS_ERROR);
            return -1;
        }
        *sent += (size_t)n;
        while (iovcnt > 0 && (size_t)n >= iov[0].iov_len) {
            n -= (ssize_t)iov[0].iov_len;
            iov++;
            iovcnt--;
        }
        if (iovcnt > 0) {
            iov[0].iov_base = (char *)iov[0].iov_base + n;
            iov[0].iov_len -= (size_t)n;
        }
    }

    audit_metrics_set_status(AUDIT_PROTOCOL_TCP, AUDIT_STATUS_CONNECTED);
    return 0;
}

// Close TCP connection
static void closeTcp(void) {
    if (config.tcp_socket != -1) {
        close(config.tcp_socket);
        config.tcp_socket = -1;
    }
    audit_metrics_set_status(AUDIT_PROTOCOL_TCP, AUDIT_STATUS_DISCONNECTED);
    config.tcp_connected = 0;
}

// Monotonic clock in microseconds
static long long ustime_monotonic(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

// Bytes queued and not yet written. Read buffer_read first: buffer_written
// only grows, so the difference can never be negative.
static inline size_t ringUsed(void) {
    uint64_t r = __atomic_load_n(&config.buffer_read, __ATOMIC_ACQUIRE);
    uint64_t w = __atomic_load_n(&config.buffer_written, __ATOMIC_ACQUIRE);
    return (size_t)(w - r);
}

// Copy one entry into the ring and publish it. Main thread only: it is the
// single producer, so no lock is needed. Returns len, or 0 if it does not fit.
static size_t circularBufferWrite(const char *data, size_t len) {
    if (!config.buffer || len == 0) {
        return 0;
    }

    uint64_t w = __atomic_load_n(&config.buffer_written, __ATOMIC_RELAXED);
    uint64_t r = __atomic_load_n(&config.buffer_read, __ATOMIC_ACQUIRE);
    size_t used = (size_t)(w - r);

    /* Whole entries only: an entry that does not fit is dropped by the
     * caller rather than queued in part, which would leave a broken line. */
    if (len > config.buffer_size - used) {
        return 0;
    }

    size_t head = (size_t)(w % config.buffer_size);
    size_t first = config.buffer_size - head;
    if (len <= first) {
        memcpy(config.buffer + head, data, len);
    } else {
        memcpy(config.buffer + head, data, first);
        memcpy(config.buffer, data + first, len - first);
    }

    /* SEQ_CST, not just RELEASE: it pairs with the writer's store to
     * writer_sleeping (see wakeWriterIfSleeping and auditLogWorker). */
    __atomic_store_n(&config.buffer_written, w + len, __ATOMIC_SEQ_CST);
    audit_metrics_update_buffer_peak(used + len);
    return len;
}

// Signal the writer only if it is asleep, or napping while the ring is
// filling up. While it is busy or napping it picks new bytes up by itself,
// so a busy server signals rarely. Main thread only, after
// circularBufferWrite published the entry.
static inline void wakeWriterIfSleeping(void) {
    int state = __atomic_load_n(&config.writer_sleeping, __ATOMIC_SEQ_CST);
    if (state == AUDIT_WRITER_AWAKE || state == AUDIT_WRITER_BACKOFF) {
        return;                    /* busy, or waiting for the destination */
    }
    if (state == AUDIT_WRITER_NAPPING &&
        ringUsed() < config.buffer_size / AUDIT_WAKE_FILL_DIVISOR) {
        return;                    /* it will be back within one nap */
    }
    if (__atomic_compare_exchange_n(&config.writer_sleeping, &state, AUDIT_WRITER_AWAKE,
                                    0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
        pthread_mutex_lock(&config.buffer_mutex);
        pthread_cond_signal(&config.buffer_cond);
        pthread_mutex_unlock(&config.buffer_mutex);
        audit_metrics_inc_writer_wakeup();
    }
}

// Describe len bytes of the ring starting at counter pos as one or two
// segments, without copying. Writer thread only.
static int circularBufferSegments(uint64_t pos, size_t len, struct iovec iov[2]) {
    if (!config.buffer || len == 0) {
        return 0;
    }
    size_t tail = (size_t)(pos % config.buffer_size);
    size_t first = config.buffer_size - tail;
    iov[0].iov_base = config.buffer + tail;
    if (len <= first) {
        iov[0].iov_len = len;
        return 1;
    }
    iov[0].iov_len = first;
    iov[1].iov_base = config.buffer;
    iov[1].iov_len = len - first;
    return 2;
}

// Trim the segments to the leading whole entries (up to and including the
// last newline) and return their total length. If there is no newline at
// all, keep everything, so the writer can never stall on a chunk.
static size_t wholeEntriesSegments(struct iovec iov[2], int *iovcnt) {
    size_t total = 0;
    for (int s = 0; s < *iovcnt; s++) {
        total += iov[s].iov_len;
    }
    for (int s = *iovcnt - 1; s >= 0; s--) {
        const char *base = iov[s].iov_base;
        for (size_t i = iov[s].iov_len; i > 0; i--) {
            if (base[i - 1] == '\n') {
                iov[s].iov_len = i;
                *iovcnt = s + 1;
                size_t kept = 0;
                for (int k = 0; k <= s; k++) {
                    kept += iov[k].iov_len;
                }
                return kept;
            }
        }
    }
    return total;
}

// Length of the leading whole entries (up to and including the last
// newline) in the len bytes of the ring at counter pos. Writer thread only.
static size_t wholeEntriesPrefix(uint64_t pos, size_t len) {
    struct iovec iov[2];
    int iovcnt = circularBufferSegments(pos, len, iov);
    for (int s = iovcnt - 1; s >= 0; s--) {
        const char *base = iov[s].iov_base;
        for (size_t i = iov[s].iov_len; i > 0; i--) {
            if (base[i - 1] == '\n') {
                size_t kept = i;
                for (int k = 0; k < s; k++) {
                    kept += iov[k].iov_len;
                }
                return kept;
            }
        }
    }
    return 0;
}

// Number of entries (newlines) in the len bytes of the ring at counter pos.
static uint64_t countEntries(uint64_t pos, size_t len) {
    struct iovec iov[2];
    int iovcnt = circularBufferSegments(pos, len, iov);
    uint64_t n = 0;
    for (int s = 0; s < iovcnt; s++) {
        const char *p = iov[s].iov_base, *end = p + iov[s].iov_len;
        while ((p = memchr(p, '\n', (size_t)(end - p))) != NULL) {
            n++;
            p++;
        }
    }
    return n;
}

// audit.buffer_full_policy block: wait up to audit.buffer_full_timeout_ms
// for room for len bytes. Main thread only. Returns 1 if there is room.
// The writer never waits for the main thread, so this cannot deadlock; it
// only delays the command being audited.
static int waitForBufferSpace(size_t len) {
    long long t0 = ustime_monotonic();
    long long deadline = t0 + (long long)config.buffer_full_timeout_ms * 1000;
    int ok = 0;

    pthread_mutex_lock(&config.buffer_mutex);
    __atomic_store_n(&config.producer_waiting, 1, __ATOMIC_SEQ_CST);
    while (1) {
        uint64_t r = __atomic_load_n(&config.buffer_read, __ATOMIC_SEQ_CST);
        uint64_t w = __atomic_load_n(&config.buffer_written, __ATOMIC_RELAXED);
        if (config.buffer_size - (size_t)(w - r) >= len) {
            ok = 1;
            break;
        }
        /* Make sure the writer is draining: wake it if it is asleep or
         * napping. In backoff it is waiting for the destination; waking it
         * would not help. We hold buffer_mutex, so it wakes once we wait. */
        int state = __atomic_load_n(&config.writer_sleeping, __ATOMIC_SEQ_CST);
        if ((state == AUDIT_WRITER_ASLEEP || state == AUDIT_WRITER_NAPPING) &&
            __atomic_compare_exchange_n(&config.writer_sleeping, &state, AUDIT_WRITER_AWAKE,
                                        0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            pthread_cond_signal(&config.buffer_cond);
            audit_metrics_inc_writer_wakeup();
        }
        long long now = ustime_monotonic();
        if (now >= deadline) {
            break;
        }
        /* Wait in slices of at most 10 ms, so a missed wake-up costs little. */
        long long slice = deadline - now < 10000 ? deadline - now : 10000;
        auditCondWaitUs(&config.space_cond, &config.buffer_mutex, (long)slice);
    }
    __atomic_store_n(&config.producer_waiting, 0, __ATOMIC_SEQ_CST);
    pthread_mutex_unlock(&config.buffer_mutex);

    audit_metrics_buffer_full_wait((uint64_t)(ustime_monotonic() - t0));
    return ok;
}

// Count an entry dropped because the ring was full, and warn in the server
// log: on the first drop, then at most once per AUDIT_DROP_WARN_INTERVAL
// seconds with the drops since the last warning. Main thread only.
static void noteBufferDrop(size_t len) {
    static mstime_t last_warning = 0;
    static uint64_t events_since = 0, bytes_since = 0;

    audit_metrics_buffer_drop(len);
    audit_metrics_inc_error();          /* drops have always counted as errors */
    events_since++;
    bytes_since += len;

    int first = last_warning == 0;
    if (auditWarningDue(&last_warning, AUDIT_DROP_WARN_INTERVAL)) {
        ValkeyModule_Log(NULL, "warning",
            "Audit buffer full: dropped %llu audit entries (%llu bytes) %s. "
            "The audit destination is not keeping up; consider a larger audit.buffer_size. "
            "INFO audit shows buffer_dropped_events.",
            (unsigned long long)events_since, (unsigned long long)bytes_since,
            first ? "so far" : "since the last warning");
        events_since = 0;
        bytes_since = 0;
    }
}

// Queue one formatted entry of `len` bytes. `message` must have room for two
// more bytes (newline + NUL) at message[len].
static void writeAuditEntry(char *message, size_t len) {
    if (!config.enabled || !config.protocol_ready || len == 0) {
        return;
    }

    audit_metrics_inc_event();

    /* Add newline if needed */
    if (message[len-1] != '\n') {
        message[len] = '\n';
        message[len+1] = '\0';
        len++;
    }
    
    /* Only the main thread queues entries (all callers are server event and
     * auth callbacks), so the ring needs no lock here: see
     * circularBufferWrite. All output goes through the ring buffer: the main
     * thread never writes to the destination itself. */
    if (circularBufferWrite(message, len) == 0) {
        /* Buffer full. With the block policy, wait (bounded) for the writer
         * to make room; otherwise, or if that times out, drop the entry. */
        if (config.buffer_full_policy != AUDIT_BUFFER_FULL_BLOCK || !config.buffer ||
            !waitForBufferSpace(len) || circularBufferWrite(message, len) == 0) {
            noteBufferDrop(len);
            return;
        }
    }
    wakeWriterIfSleeping();
    
}

void writeAuditLog(const char *format, ...) {
    if (!config.enabled || !config.protocol_ready || !format) {
        return;
    }

    va_list args;
    char message[AUDIT_ENTRY_MAX];

    va_start(args, format);
    vsnprintf(message, sizeof(message) - 2, format, args);
    va_end(args);

    writeAuditEntry(message, strlen(message));
}

/* Formatted "YYYY-MM-DD HH:MM:SS" for the current second. localtime() takes
 * glibc's global lock and, with TZ unset, stats /etc/localtime on every
 * call, so it is only called when the second changes. Main thread only:
 * every caller runs in a command or event callback. localtime() (not
 * localtime_r) is kept so a change to /etc/localtime is still noticed. */
static const char *auditTimestamp(void) {
    static time_t cached_sec = (time_t)-1;
    static char cached[26];
    time_t now = time(NULL);
    if (now != cached_sec) {
        struct tm *tm_info = localtime(&now);
        if (!tm_info || strftime(cached, sizeof(cached), "%Y-%m-%d %H:%M:%S", tm_info) == 0)
            cached[0] = '\0';
        cached_sec = now;
    }
    return cached;
}

static int formatEventText(char *buffer, size_t size, const char *category, const char *command, const char *command_args, unsigned long long client_id, const char *username, const char *client_ip, int client_port, const char *flag, long long duration_us, long long dirty, const char *error) {
    const char *timestamp = auditTimestamp();

    return snprintf(buffer, size, "[%s] [%s] %s result=%s duration_us=%lld keys_modified=%lld client_id=%llu username=%s client_ip=%s:%d server_hostname=%s%s%s%s%s",
             timestamp, category, command, flag, duration_us, dirty, client_id, username, client_ip, client_port, server_hostname,
             (command_args && *command_args) ? " " : "",
             (command_args && *command_args) ? command_args : "",
             (error && *error) ? " " : "",
             (error && *error) ? error : "");
}

static int formatEventJson(char *buffer, size_t size, const char *category, const char *command, const char *command_args, unsigned long long client_id, const char *username, const char *client_ip, int client_port, const char *flag, long long duration_us, long long dirty, const char *error) {
    const char *timestamp = auditTimestamp();

    return snprintf(buffer, size,
        "{\"timestamp\":\"%s\",\"category\":\"%s\",\"command\":\"%s\",\"command_args\":\"%s\",\"result\":\"%s\",\"duration_us\":%lld,\"keys_modified\":%lld,\"client_id\":%llu,\"username\":\"%s\",\"client_ip\":\"%s\",\"client_port\":%d,\"server_hostname\":\"%s\",\"error\":\"%s\"}",
        timestamp, category, command, command_args ? command_args : "", flag, duration_us, dirty, client_id, username, client_ip, client_port, server_hostname, error ? error : "");
}

static int formatEventCsv(char *buffer, size_t size, const char *category, const char *command, const char *command_args, unsigned long long client_id, const char *username, const char *client_ip, int client_port, const char *flag, long long duration_us, long long dirty, const char *error) {
    const char *timestamp = auditTimestamp();

    char escaped_args[1024] = "";
    if (command_args) {
        const char *src = command_args;
        char *dst = escaped_args;
        while (*src && (dst - escaped_args < (int)sizeof(escaped_args) - 2)) {
            if (*src == ',') *dst++ = '\\';
            *dst++ = *src++;
        }
        *dst = '\0';
    }

    char escaped_error[512] = "";
    if (error) {
        const char *src = error;
        char *dst = escaped_error;
        while (*src && (dst - escaped_error < (int)sizeof(escaped_error) - 2)) {
            if (*src == ',') *dst++ = '\\';
            *dst++ = *src++;
        }
        *dst = '\0';
    }

    return snprintf(buffer, size, "%s,%s,%s,%s,%s,%lld,%lld,%llu,%s,%s,%d,%s,%s",
             timestamp, category, command, escaped_args, flag, duration_us, dirty, client_id, username, client_ip, client_port, server_hostname, escaped_error);
}

static void logAuditEventFull(const char *category, const char *command, const char *command_args, unsigned long long client_id, const char *username, const char *client_ip, int client_port, int flag, long long duration_us, long long dirty, const char *error) {
    if (!config.enabled || !config.protocol_ready) {
        return;
    }

    char buffer[AUDIT_ENTRY_MAX];
    const char* flag_texts[] = {"FAILURE", "SUCCESS", "ATTEMPT", "EXECUTE", "ERROR", "DEBUG"};
    const char* flag_text = flag_texts[flag];
    int n;

    switch(config.format) {
        case FORMAT_JSON:
            n = formatEventJson(buffer, sizeof(buffer), category, command, command_args, client_id, username, client_ip, client_port, flag_text, duration_us, dirty, error);
            break;
        case FORMAT_CSV:
            n = formatEventCsv(buffer, sizeof(buffer), category, command, command_args, client_id, username, client_ip, client_port, flag_text, duration_us, dirty, error);
            break;
        case FORMAT_TEXT:
        default:
            n = formatEventText(buffer, sizeof(buffer), category, command, command_args, client_id, username, client_ip, client_port, flag_text, duration_us, dirty, error);
            break;
    }
    if (n <= 0) {
        return;
    }

    // Same cap the former writeAuditLog("%s", buffer) pass applied
    // (vsnprintf into sizeof - 2), so output is unchanged.
    size_t len = (size_t)n;
    if (len > sizeof(buffer) - 3) {
        len = sizeof(buffer) - 3;
    }
    writeAuditEntry(buffer, len);
}

static void logAuditEvent(const char *category, const char *command, const char *command_args, unsigned long long client_id, const char *username, const char *client_ip, int client_port, int flag) {
    logAuditEventFull(category, command, command_args, client_id, username, client_ip, client_port, flag, 0, 0, "");
}

// Function to gather current filter statistics
AuditFilterStats getAuditFilterStats(void) {
    AuditFilterStats stats = {0};
    
    // Gather snapshot data
    stats.hash_table_size = COMMAND_TABLE_SIZE;
    stats.user_commands_count = user_command_count;
    stats.user_commands_max = MAX_USER_COMMANDS;
    stats.prefix_filters_count = prefix_filter_count;
    
    // Count hash table usage
    stats.hash_table_used = 0;
    for (int i = 0; i < COMMAND_TABLE_SIZE; i++) {
        if (command_info_table[i].name != NULL) {  
            stats.hash_table_used++;
        }
    }
    
    // Count custom categories
    stats.custom_categories_count = 0;
    CustomCategory *cat = custom_categories_head;
    while (cat) {
        stats.custom_categories_count++;
        cat = cat->next;
    }
    
    return stats;
}

// Function to get a copy of runtime statistics
AuditRuntimeStats getAuditRuntimeStats(void) {
    AuditRuntimeStats stats;

    stats.prefix_filter_checks = audit_filter_stats.prefix_filter_checks;
    stats.prefix_filter_matches = audit_filter_stats.prefix_filter_matches;
    stats.custom_category_matches = audit_filter_stats.custom_category_matches;
    stats.user_command_lookups = audit_filter_stats.user_command_lookups;
    return stats;
}

// Buffer size and current fill level for INFO audit
AuditBufferStats getAuditBufferStats(void) {
    AuditBufferStats stats = {0};

    stats.size = config.buffer_size;

    if (config.buffer != NULL) {
        stats.used = ringUsed();
    }
    return stats;
}

/////   Section for exclusion rules functions  /////
// Free the entire exclusion rules list
void freeExclusionRules() {
    ExclusionRule *current = exclusion_rules_head;
    while (current != NULL) {
        ExclusionRule *next = current->next;
        if (current->username)  ValkeyModule_Free(current->username);
        if (current->ip_address) ValkeyModule_Free(current->ip_address);
        ValkeyModule_Free(current);
        current = next;
    }
    exclusion_rules_head = NULL;
}

int isRuleAlreadyExcluded(const char *username, const char *ip_address) {
    ExclusionRule *current = exclusion_rules_head;
    while (current != NULL) {
        // Check if this rule matches
        int username_match = (username == NULL && current->username == NULL) ||
                            (username != NULL && current->username != NULL && 
                             strcasecmp(current->username, username) == 0);
        
        int ip_match = (ip_address == NULL && current->ip_address == NULL) ||
                       (ip_address != NULL && current->ip_address != NULL && 
                        strcmp(current->ip_address, ip_address) == 0);
        
        if (username_match && ip_match) {
            return 1;  // Found a match
        }
        
        current = current->next;
    }
    return 0;  // No match found
}

void addExclusionRule(const char *username, const char *ip_address) {
    // Skip if both are NULL (shouldn't happen)
    if (username == NULL && ip_address == NULL) return;
    
    // IP address must be valid if provided
    if (ip_address != NULL && !isValidIP(ip_address)) return;
    
    // Check for duplicate rule
    if (isRuleAlreadyExcluded(username, ip_address)) return;
    
    ExclusionRule *new_rule = (ExclusionRule*)ValkeyModule_Alloc(sizeof(ExclusionRule));
    if (new_rule == NULL) return;  // Out of memory
    
    // Initialize fields
    new_rule->username = username ? ValkeyModule_Strdup(username) : NULL;
    new_rule->ip_address = ip_address ? ValkeyModule_Strdup(ip_address) : NULL;
    
    // Check for memory allocation failures
    if ((username && new_rule->username == NULL) || 
        (ip_address && new_rule->ip_address == NULL)) {
        if (new_rule->username)  ValkeyModule_Free(new_rule->username);
        if (new_rule->ip_address)  ValkeyModule_Free(new_rule->ip_address);
        ValkeyModule_Free(new_rule);
        return;  // Out of memory
    }
    
    // Add at the beginning of the list
    new_rule->next = exclusion_rules_head;
    exclusion_rules_head = new_rule;
    
    // Log the added rule
    char log_message[256];
    if (username && ip_address) {
        snprintf(log_message, sizeof(log_message), 
                "Added exclusion rule: username=%s, ip=%s", username, ip_address);
    } else if (username) {
        snprintf(log_message, sizeof(log_message), 
                "Added exclusion rule: username=%s (any IP)", username);
    } else {
        snprintf(log_message, sizeof(log_message), 
                "Added exclusion rule: ip=%s (any username)", ip_address);
    }

    if (loglevel_debug) {
        printf("%s\n", log_message);
    }
}

int isClientExcluded(const char *username, const char *ip_address) {
    if (username == NULL && ip_address == NULL) {
        return 0;  // No username or IP - can't match
    }

    ExclusionRule *current = exclusion_rules_head;
    while (current != NULL) {
        // Check if this rule applies to the client

        // Case 1: Rule is username-only (no IP specified in rule)
        if (current->username != NULL && current->ip_address == NULL) {
            // Check if username matches
            if (username != NULL && strcasecmp(current->username, username) == 0) {
                return 1;  // Client should be excluded from audit
            }
        }

        // Case 2: Rule is IP-only (no username specified in rule)
        else if (current->username == NULL && current->ip_address != NULL) {
            // Check if IP matches
            if (ip_address != NULL && strcmp(current->ip_address, ip_address) == 0) {
                return 1;  // Client should be excluded from audit
            }
        }

        // Case 3: Rule is both username and IP
        else if (current->username != NULL && current->ip_address != NULL) {
            // Both username AND IP must match
            if (username != NULL && ip_address != NULL && 
                strcasecmp(current->username, username) == 0 && 
                strcmp(current->ip_address, ip_address) == 0) {
                return 1;  // Client should be excluded from audit
            }
        }

        current = current->next;
    }

    return 0;  // No matching rule found
}

int isUsernameExcluded(const char *username) {
    if (username == NULL) {
        return 0;
    }
    
    return isClientExcluded(username, NULL);
}

int isIPExcluded(const char *ip_address) {
    if (ip_address == NULL) {
        return 0;
    }
    
    return isClientExcluded(NULL, ip_address);
}

void updateNoAuditFlags() {
    // Update the no_audit flag for all clients based on current rules
    for (unsigned int i = 0; i < USERNAME_HASH_SIZE; ++i) {
        ClientUsernameEntry *current = username_hash[i];
        while (current != NULL) {
            // Check if this client matches any exclusion rule
            current->no_audit = isClientExcluded(current->username, current->ip_address);
            current = current->next;
        }
    }
}

// Parse the comma-separated rules input and update the exclusion rules list
void updateExclusionRules(const char *csv_list) {
    // First, reset all no_audit flags in the client hash table
    for (unsigned int i = 0; i < USERNAME_HASH_SIZE; ++i) {
        ClientUsernameEntry *current = username_hash[i];
        while (current != NULL) {
            current->no_audit = 0;
            current = current->next;
        }
    }
    
    // Clear previous entries in the excluded list
    freeExclusionRules();

    // If empty list, just return - all flags are already reset
    if (csv_list == NULL || *csv_list == '\0') return;

    // Make a copy of the list so we can modify it
    char *list_copy = ValkeyModule_Strdup(csv_list);
    if (list_copy == NULL) return;

    // Parse the comma-separated values
    char *token = strtok(list_copy, ",");
    while (token != NULL) {
        // Trim whitespace
        while (*token == ' ') token++;
        char *end = token + strlen(token) - 1;
        while (end > token && *end == ' ') end--;
        *(end + 1) = '\0';

        // Check if not empty
        if (*token != '\0') {
            char *username = NULL;
            char *ip_address = NULL;
            
            // Parse the rule format "username@ip" or just "username" or "@ip"
            char *at_sign = strchr(token, '@');
            if (at_sign != NULL) {
                // We have "@" - split into username and IP parts
                *at_sign = '\0'; // Split the string
                
                // Handle username part (left of @)
                if (at_sign > token) { // There's something before @
                    username = token;
                }
                
                // Handle IP part (right of @)
                if (*(at_sign + 1) != '\0') { // There's something after @
                    ip_address = at_sign + 1;
                    
                    // Validate the IP address
                    if (!isValidIP(ip_address)) {
                        // Log invalid IP but continue processing other rules
                        char log_message[256];
                        snprintf(log_message, sizeof(log_message), 
                                "Invalid IP address in exclusion rule: %s", ip_address);
                        if (loglevel_debug) {
                            printf("%s\n", log_message);
                        }
        
                        // Skip this rule
                        token = strtok(NULL, ",");
                        continue;
                    }
                }
            } else {
                // No @ sign, treat as username only
                username = token;
            }
            
            // Add to exclusion rules if at least one part is specified
            if (username != NULL || ip_address != NULL) {
                addExclusionRule(username, ip_address);
                
                // Update no_audit flags for matching clients
                updateNoAuditFlags();
            }
        }

        token = strtok(NULL, ",");
    }

    ValkeyModule_Free(list_copy);
}

// Clear all exclusion rules - to be used when the configuration is set to empty
int clearAuditExclusionRules(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    // Reset all no_audit flags in the client hash table
    for (unsigned int i = 0; i < USERNAME_HASH_SIZE; ++i) {
        ClientUsernameEntry *current = username_hash[i];
        while (current != NULL) {
            current->no_audit = 0;
            current = current->next;
        }
    }
    
    // Free all exclusion rules
    freeExclusionRules();
    
    return VALKEYMODULE_OK;
}


/////   Section for client hash table functions  /////
// Find the entry for client_id in the clients hash table
// Helper function to get client entry from hash table
ClientUsernameEntry* getClientEntry(uint64_t client_id) {
    // Get hash index
    unsigned int hash_index = client_id % USERNAME_HASH_SIZE;
    
    // Search for the client in the linked list
    ClientUsernameEntry *entry = username_hash[hash_index];
    while (entry != NULL) {
        if (entry->client_id == client_id) {
            return entry;
        }
        entry = entry->next;
    }
    
    // Not found
    return NULL;
}

// Add or update a client ID to username mapping
// also set the no_audit flag if the username is to be excluded
void storeClientInfo(uint64_t client_id, const char *username, const char *ip_address,
                     int client_port, int no_audit) {
    // Allocate memory for the new entry
    ClientUsernameEntry *entry = ValkeyModule_Alloc(sizeof(ClientUsernameEntry));
    if (entry == NULL) {
        return;
    }
    
    // Make a copy of the username
    char *username_copy = ValkeyModule_Strdup(username);
    if (username_copy == NULL) {
        // Handle strdup failure
        ValkeyModule_Free(entry);
        return;
    }
    
    // Make a copy of the IP address
    char *ip_copy = NULL;
    if (ip_address != NULL) {
        ip_copy = ValkeyModule_Strdup(ip_address);
        if (ip_copy == NULL) {
            // Handle strdup failure for IP
            ValkeyModule_Free(username_copy);
            ValkeyModule_Free(entry);
            return;
        }
    }
    
    // Initialize the entry
    entry->client_id = client_id;
    entry->username = username_copy;
    entry->ip_address = ip_copy;
    entry->client_port = client_port;
    entry->no_audit = no_audit;
    entry->next = NULL;
    
    // Calculate hash value (using simple modulo hash)
    unsigned int hash_index = client_id % USERNAME_HASH_SIZE;
    
    // Add to hash table with basic collision handling (linked list chaining)
    if (username_hash[hash_index] == NULL) {
        // First entry at this hash index
        username_hash[hash_index] = entry;
    } else {
        // Collision - update in place if client_id already exists,
        // otherwise append the new entry at the tail of the chain.
        ClientUsernameEntry *current = username_hash[hash_index];

        for (;;) {
            if (current->client_id == client_id) {
                // Client ID already exists - update the entry
                ValkeyModule_Free(current->username);  // Free the old username
                current->username = username_copy;
                
                // Update IP address
                if (current->ip_address != NULL) {
                    ValkeyModule_Free(current->ip_address);
                }
                current->ip_address = ip_copy;
                
                current->client_port = client_port;
                current->no_audit = no_audit;
                ValkeyModule_Free(entry);  
                return;
            }
            if (current->next == NULL) {
                break;
            }
            current = current->next;
        }

        current->next = entry;
    }
}

// Remove a client ID from the hash table
void removeClientInfo(uint64_t client_id) {
    // Get hash index
    unsigned int hash_index = client_id % USERNAME_HASH_SIZE;
    
    ClientUsernameEntry *entry = username_hash[hash_index];
    ClientUsernameEntry *prev = NULL;
    
    while (entry) {
        if (entry->client_id == client_id) {
            // Found the entry to remove
            if (prev) {
                prev->next = entry->next;
            } else {
                username_hash[hash_index] = entry->next;
            }
            
            // Free memory
            ValkeyModule_Free(entry->username);
            if (entry->ip_address != NULL) {
                ValkeyModule_Free(entry->ip_address);
            }
            ValkeyModule_Free(entry);
            return;
        }
        prev = entry;
        entry = entry->next;
    }
}

// Initialize hash table
void initClientInfoHashTable() {
    for (unsigned int i = 0; i < USERNAME_HASH_SIZE; i++) {
        username_hash[i] = NULL;
    }
}

// Clean up hash table memory when shutting down
void cleanupClientInfoHashTable() {
    for (unsigned int i = 0; i < USERNAME_HASH_SIZE; i++) {
        ClientUsernameEntry *current = username_hash[i];
        while (current != NULL) {
            ClientUsernameEntry *next = current->next;
            ValkeyModule_Free(current->username);
            if (current->ip_address != NULL) {
                ValkeyModule_Free(current->ip_address);
            }
            ValkeyModule_Free(current);
            current = next;
        }
        username_hash[i] = NULL;
    }
}

// Print the contents of the user hash table
void printUserHashContents(ValkeyModuleCtx *ctx) {
    char buffer[4096] = "User hash table contents:\n";
    size_t offset = strlen(buffer);
    size_t remaining = sizeof(buffer) - offset;
    int empty = 1;

    for (size_t i = 0; i < USERNAME_HASH_SIZE; i++) {
        ClientUsernameEntry *entry = username_hash[i];
        
        while (entry && remaining > 0) {
            int written = snprintf(buffer + offset, remaining,
                      "Client ID: %llu, Username: %s, ClientIP: %s, ClientPort: %d, NoAudit: %d \n",
                      (unsigned long long)entry->client_id,
                      entry->username ? entry->username : "NULL",
                      entry->ip_address,
                      entry->client_port,
                      entry->no_audit);
            
            if (written > 0 && (size_t)written < remaining) {
                offset += written;
                remaining -= written;
                empty = 0;
            } else {
                // Buffer full
                break;
            }
            
            entry = entry->next;
        }
        
        if (remaining <= 0) {
            break;
        }
    }
    
    if (empty) {
        snprintf(buffer + strlen(buffer), sizeof(buffer) - strlen(buffer), "  (empty)\n");
    }
    
    // log to server log for admin viewing
    ValkeyModule_Log(ctx, "notice", "%s", buffer);
}

// Get client type string
static const char* getClientTypeStr(ValkeyModuleClientInfo *ci) {
    if (ci->flags & VALKEYMODULE_CLIENTINFO_FLAG_FAKE)    return "internal";
    if (ci->flags & VALKEYMODULE_CLIENTINFO_FLAG_PRIMARY) return "primary";
    if (ci->flags & VALKEYMODULE_CLIENTINFO_FLAG_REPLICA) return "replica";
    if (ci->flags & VALKEYMODULE_CLIENTINFO_FLAG_MODULE)  return "module";
    if (ci->flags & VALKEYMODULE_CLIENTINFO_FLAG_MONITOR) return "monitor";
    if (ci->flags & VALKEYMODULE_CLIENTINFO_FLAG_PUBSUB)  return "pubsub";
    return "normal";
}

// Helper function to update client username when auth fails with different username
void updateClientUsernameOnAuthFailure(ValkeyModuleCtx *ctx, uint64_t client_id) {
    ClientUsernameEntry *client = getClientEntry(client_id);
    if (client) {
        // Free the old username if it exists
        if (client->username) {
            ValkeyModule_Free(client->username);
            client->username = NULL;
        }
        
        // Get the correct username from the clientId
        ValkeyModuleString *correct_username_str = ValkeyModule_GetClientUserNameById(ctx, client_id);
        if (correct_username_str) {
            size_t username_len;
            const char *correct_username = ValkeyModule_StringPtrLen(correct_username_str, &username_len);
            
            if (correct_username && username_len > 0) {
                // Allocate memory for the new username
                client->username = ValkeyModule_Alloc(username_len + 1);
                if (client->username) {
                    strncpy(client->username, correct_username, username_len);
                    client->username[username_len] = '\0';  // Ensure null termination
                }
            }
            
            // Free the ValkeyModuleString
            ValkeyModule_FreeString(ctx, correct_username_str);
        }
    }
}

/////  Section for filtering functions /////
// Initialize prefix filters
void initPrefixFilters(void) {
    for (int i = 0; i <= MAX_PREFIX_LENGTH; i++) {
        prefix_filters_by_length[i] = NULL;
    }
    prefix_filter_count = 0;
}

// Add a prefix filter
int addPrefixFilter(const char *prefix_str, uint32_t filter_action, uint32_t custom_category) {
    if (!prefix_str || strlen(prefix_str) == 0) {
        return VALKEYMODULE_ERR;
    }
    
    size_t prefix_len = strlen(prefix_str);
    
    // Remove trailing wildcard if present
    if (prefix_str[prefix_len - 1] == '*') {
        prefix_len--;
    }
    
    if (prefix_len == 0 || prefix_len > MAX_PREFIX_LENGTH) {
        return VALKEYMODULE_ERR;
    }
    
    // Check for duplicate
    PrefixFilter *existing = prefix_filters_by_length[prefix_len];
    while (existing) {
        if (strncasecmp(existing->prefix, prefix_str, prefix_len) == 0) {
            // Update existing filter
            existing->filter_action = filter_action;
            existing->custom_category = custom_category;
            return VALKEYMODULE_OK;
        }
        existing = existing->next;
    }
    
    // Create new filter
    PrefixFilter *filter = ValkeyModule_Alloc(sizeof(PrefixFilter));
    if (!filter) return VALKEYMODULE_ERR;
    
    filter->prefix = ValkeyModule_Alloc(prefix_len + 1);
    if (!filter->prefix) {
        ValkeyModule_Free(filter);
        return VALKEYMODULE_ERR;
    }
    
    strncpy(filter->prefix, prefix_str, prefix_len);
    filter->prefix[prefix_len] = '\0';
    filter->prefix_len = prefix_len;
    filter->filter_action = filter_action;
    filter->custom_category = custom_category;
    
    // Add to appropriate length bin
    filter->next = prefix_filters_by_length[prefix_len];
    prefix_filters_by_length[prefix_len] = filter;
    prefix_filter_count++;
    
    return VALKEYMODULE_OK;
}

// Check if command matches any prefix filter
// Returns: -1 if no match, filter_action if matched
static inline int checkPrefixFilters(const char *cmd_str, size_t cmd_len, uint32_t *out_category) {
    audit_filter_stats.prefix_filter_checks++;
    
    // Check prefix lengths from longest to shortest for specificity
    for (int len = (cmd_len < MAX_PREFIX_LENGTH ? cmd_len : MAX_PREFIX_LENGTH); len > 0; len--) {
        PrefixFilter *filter = prefix_filters_by_length[len];
        
        while (filter) {
            if (filter->prefix_len <= cmd_len) {
                // Case-insensitive prefix comparison
                int match = 1;
                for (size_t i = 0; i < filter->prefix_len; i++) {
                    if (tolower(cmd_str[i]) != tolower(filter->prefix[i])) {
                        match = 0;
                        break;
                    }
                }
                
                if (match) {
                    audit_filter_stats.prefix_filter_matches++;
                    if (out_category) {
                        *out_category = filter->custom_category;
                    }
                    return filter->filter_action;
                }
            }
            filter = filter->next;
        }
    }
    
    return -1;  // No match
}

// Free all prefix filters
void freePrefixFilters(void) {
    for (int i = 0; i <= MAX_PREFIX_LENGTH; i++) {
        PrefixFilter *current = prefix_filters_by_length[i];
        while (current) {
            PrefixFilter *next = current->next;
            ValkeyModule_Free(current->prefix);
            ValkeyModule_Free(current);
            current = next;
        }
        prefix_filters_by_length[i] = NULL;
    }
    prefix_filter_count = 0;
}

// Add or update a user-defined command
int addOrUpdateUserCommand(const char *cmd_name, int firstkey, int lastkey, 
                           int keystep, uint32_t filter_action, uint32_t custom_category) {
    if (!cmd_name || strlen(cmd_name) == 0 || strlen(cmd_name) > 32) {
        return VALKEYMODULE_ERR;
    }
    
    size_t cmd_len = strlen(cmd_name);
    char *normalized_name = ValkeyModule_Alloc(cmd_len + 1);
    if (!normalized_name) {
        return VALKEYMODULE_ERR;
    }
    
    for (size_t i = 0; i < cmd_len; i++) {
        normalized_name[i] = tolower((unsigned char)cmd_name[i]);
    }
    normalized_name[cmd_len] = '\0';
    
    // Is this already a user command, so update
    for (int i = 0; i < user_command_count; i++) {
        if (user_commands[i] && strcasecmp(user_commands[i]->name, normalized_name) == 0) {
            // Update existing 
            user_commands[i]->firstkey = firstkey;
            user_commands[i]->lastkey = lastkey;
            user_commands[i]->keystep = keystep;
            user_commands[i]->filter_action = filter_action;
            user_commands[i]->custom_category = custom_category;
            
            // Update hash table entry - MUST VERIFY NAME MATCHES
            unsigned long hash = hash_commands(normalized_name, cmd_len) % COMMAND_TABLE_SIZE;
            size_t index = hash;
            size_t start_index = index;
            int found = 0;
            
            do {
                if (command_info_table[index].name != NULL) {
                    // Verify this is actually our command
                    if (strcasecmp(command_info_table[index].name, normalized_name) == 0) {
                        // Found the correct entry - update it
                        command_info_table[index].info->firstkey = firstkey;
                        command_info_table[index].info->lastkey = lastkey;
                        command_info_table[index].info->keystep = keystep;
                        command_info_table[index].info->filter_action = filter_action;
                        command_info_table[index].info->custom_category = custom_category;
                        found = 1;
                        break;
                    }
                }
                index = (index + 1) % COMMAND_TABLE_SIZE;
            } while (index != start_index);
            
            // If we didn't find it in hash table, that's an error (should never happen)
            if (!found) {
                ValkeyModule_Log(NULL, "warning", 
                    "Audit: User command '%s' exists in user_commands but not in hash table", 
                    cmd_name);
                ValkeyModule_Free(normalized_name);
                return VALKEYMODULE_ERR;
            }
            
            ValkeyModule_Free(normalized_name);
            return VALKEYMODULE_OK;
        }
    }
    
    // Is this a static command we're trying to override? 
    for (int i = 0; theCommands[i].name != NULL; i++) {
        if (strcasecmp(theCommands[i].name, normalized_name) == 0) {
            // This is a static command - find and update it in hash table
            unsigned long hash = hash_commands(normalized_name, cmd_len) % COMMAND_TABLE_SIZE;
            size_t index = hash;
            size_t start_index = index;
            int found = 0;
            
            do {
                if (command_info_table[index].name != NULL) {
                    // ✅ Verify this is our command
                    if (strcasecmp(command_info_table[index].name, normalized_name) == 0) {
                        // Override the static command's filter settings
                        command_info_table[index].info->filter_action = filter_action;
                        command_info_table[index].info->custom_category = custom_category;
                        command_info_table[index].info->firstkey = firstkey;
                        command_info_table[index].info->lastkey = lastkey;
                        command_info_table[index].info->keystep = keystep;
                        found = 1;
                        break;
                    }
                }
                index = (index + 1) % COMMAND_TABLE_SIZE;
            } while (index != start_index);
            
            if (!found) {
                ValkeyModule_Log(NULL, "warning",
                    "Audit: Static command '%s' not found in hash table", cmd_name);
                ValkeyModule_Free(normalized_name);
                return VALKEYMODULE_ERR;
            }
            
            ValkeyModule_Free(normalized_name);
            return VALKEYMODULE_OK;
        }
    }
    
    // Add new user command
    if (user_command_count >= MAX_USER_COMMANDS) {
        return VALKEYMODULE_ERR;
    }
    
    // Find empty slot in hash table
    unsigned long hash = hash_commands(normalized_name, cmd_len) % COMMAND_TABLE_SIZE;
    size_t index = hash;
    size_t start_index = index;
    
    while (command_info_table[index].name != NULL) {
        index = (index + 1) % COMMAND_TABLE_SIZE;
        if (index == start_index) {
            ValkeyModule_Free(normalized_name);
            return VALKEYMODULE_ERR;  // Table full
        }
    }
    
    // Create user command record
    CommandDefinition *user_cmd = ValkeyModule_Alloc(sizeof(CommandDefinition));
    if (!user_cmd) return VALKEYMODULE_ERR;
    
    user_cmd->name = ValkeyModule_Strdup(normalized_name);
    if (!user_cmd->name) {
        ValkeyModule_Free(user_cmd);
        ValkeyModule_Free(normalized_name);
        return VALKEYMODULE_ERR;
    }
    
    user_cmd->firstkey = firstkey;
    user_cmd->lastkey = lastkey;
    user_cmd->keystep = keystep;
    user_cmd->filter_action = filter_action;
    user_cmd->custom_category = custom_category;
    user_cmd->flags = 0;
    user_cmd->hash_table_index = index;
    
    user_commands[user_command_count++] = user_cmd;
    
    // Create hash table entry
    AuditModuleCommandInfo *info = ValkeyModule_Alloc(sizeof(AuditModuleCommandInfo));
    if (!info) {
        user_command_count--;
        ValkeyModule_Free(user_cmd->name);
        ValkeyModule_Free(user_cmd);
        ValkeyModule_Free(normalized_name);
        return VALKEYMODULE_ERR;
    }
    
    info->firstkey = firstkey;
    info->lastkey = lastkey;
    info->keystep = keystep;
    info->flags = 0;
    info->filter_action = filter_action;
    info->custom_category = custom_category;
    
    // Store in hash table with name for verification
    command_info_table[index].name = user_cmd->name;  // Point to the same allocated string
    command_info_table[index].info = info;
    
    ValkeyModule_Free(normalized_name);
    return VALKEYMODULE_OK;
}

// Free user commands
void freeUserCommands(void) {
    // Clear hash table entries for all user commands
    for (int i = 0; i < user_command_count; i++) {
        if (user_commands[i]) {
            size_t idx = user_commands[i]->hash_table_index; 
            
            // Verify this is actually pointing to our user command
            if (idx < COMMAND_TABLE_SIZE && 
                command_info_table[idx].name != NULL &&
                command_info_table[idx].name == user_commands[i]->name) {
                
                // Free the info structure
                if (command_info_table[idx].info) {
                    ValkeyModule_Free(command_info_table[idx].info);
                    command_info_table[idx].info = NULL;
                }
                
                // Clear the hash table entry
                command_info_table[idx].name = NULL;
            }
            
            // Free the user command structure
            if (user_commands[i]->name) {
                ValkeyModule_Free(user_commands[i]->name);
                user_commands[i]->name = NULL;
            }
            ValkeyModule_Free(user_commands[i]);
            user_commands[i] = NULL;
        }
    }
    
    // Reset the count
    user_command_count = 0;
    
    // Restore original categories for static commands that may have been overridden
    for (int i = 0; theCommands[i].name != NULL; i++) {
        size_t cmd_len = strlen(theCommands[i].name);
        unsigned long hash = hash_commands(theCommands[i].name, cmd_len) % COMMAND_TABLE_SIZE;
        size_t index = hash;
        size_t start_index = index;
        
        // Find this command in hash table
        do {
            if (command_info_table[index].name != NULL &&
                strcasecmp(command_info_table[index].name, theCommands[i].name) == 0) {
                // Restore original values from theCommands array
                command_info_table[index].info->custom_category = theCommands[i].custom_category;
                command_info_table[index].info->filter_action = theCommands[i].filter_action;
                command_info_table[index].info->firstkey = theCommands[i].firstkey;
                command_info_table[index].info->lastkey = theCommands[i].lastkey;
                command_info_table[index].info->keystep = theCommands[i].keystep;
                break;
            }
            index = (index + 1) % COMMAND_TABLE_SIZE;
        } while (index != start_index);
    }
    
    if (loglevel_debug) {
        printf("Audit: Cleared all user commands and restored static command categories\n");
    }
}

// Initialize custom categories
void initCustomCategories(void) {
    custom_categories_head = NULL;
    next_category_bit = CATEGORY_USER_DEFINED_START;
}

// Find or create a custom category
uint32_t getOrCreateCategory(const char *category_name) {
    if (!category_name || strlen(category_name) == 0) {
        return 0;
    }
    
    // Search for existing category
    CustomCategory *cat = custom_categories_head;
    while (cat) {
        if (strcasecmp(cat->name, category_name) == 0) {
            return cat->bitmask;
        }
        cat = cat->next;
    }
    
    // Create new category
    if (next_category_bit == 0) {
        // Overflow - too many categories
        return 0;
    }
    
    cat = ValkeyModule_Alloc(sizeof(CustomCategory));
    if (!cat) return 0;
    
    cat->name = ValkeyModule_Strdup(category_name);
    if (!cat->name) {
        ValkeyModule_Free(cat);
        return 0;
    }
    
    cat->bitmask = next_category_bit;
    next_category_bit = next_category_bit << 1;  // Next bit pos
    
    // Add to list
    cat->next = custom_categories_head;
    custom_categories_head = cat;
    
    return cat->bitmask;
}

// Get category name from bitmask (for display)
const char* getCategoryName(uint32_t bitmask) {
    if (bitmask < CATEGORY_USER_DEFINED_START) {
        // Built-in categories
        if (bitmask & EVENT_CONNECTIONS) return "CONNECTIONS";
        if (bitmask & EVENT_AUTH) return "AUTH";
        if (bitmask & EVENT_CONFIG) return "CONFIG";
        if (bitmask & EVENT_KEYS) return "KEY_OP";
        if (bitmask & EVENT_OTHER) return "OTHER";
        return "unknown";
    }
    
    // User-defined categories
    CustomCategory *cat = custom_categories_head;
    while (cat) {
        if (cat->bitmask == bitmask) {
            return cat->name;
        }
        cat = cat->next;
    }
    
    return "unknown";
}

// Free all custom categories
void freeCustomCategories(void) {
    CustomCategory *current = custom_categories_head;
    while (current) {
        CustomCategory *next = current->next;
        ValkeyModule_Free(current->name);
        ValkeyModule_Free(current);
        current = next;
    }
    custom_categories_head = NULL;
    next_category_bit = CATEGORY_USER_DEFINED_START;
    
    // we need to clear the user commands as well
    freeUserCommands();  
}

/////  Module config  /////
// Protocol
ValkeyModuleString *getAuditProtocol(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    const char *protocol_str = NULL;
    const char *param_str = NULL;
    char *combined_str = NULL;
    size_t len = 0;
    
    // Determine protocol string based on the config struct
    switch(config.protocol) {
        case AUDIT_PROTOCOL_FILE:
            protocol_str = "file";
            param_str = config.file_path ? config.file_path : "";
            break;
        case AUDIT_PROTOCOL_SYSLOG:
            protocol_str = "syslog";
            // Convert facility number to string
            switch(config.syslog_facility) {
                case LOG_LOCAL0: param_str = "local0"; break;
                case LOG_LOCAL1: param_str = "local1"; break;
                case LOG_LOCAL2: param_str = "local2"; break;
                case LOG_LOCAL3: param_str = "local3"; break;
                case LOG_LOCAL4: param_str = "local4"; break;
                case LOG_LOCAL5: param_str = "local5"; break;
                case LOG_LOCAL6: param_str = "local6"; break;
                case LOG_LOCAL7: param_str = "local7"; break;
                case LOG_USER: param_str = "user"; break;
                case LOG_DAEMON: param_str = "daemon"; break;
                default: param_str = "unknown"; break;
            }
            break;
        case AUDIT_PROTOCOL_TCP:
            protocol_str = "tcp";
            // Format TCP connection as "host:port"
            if (config.tcp_host && config.tcp_port > 0) {
                // Need to allocate space for host:port format
                size_t tcp_param_len = strlen(config.tcp_host) + 16; // 16 chars should be enough for port number + colon + null
                char *tcp_param = ValkeyModule_Alloc(tcp_param_len);
                if (tcp_param) {
                    snprintf(tcp_param, tcp_param_len, "%s:%d", config.tcp_host, config.tcp_port);
                    param_str = tcp_param;
                } else {
                    param_str = "";
                }
            } else {
                param_str = "";
            }
            break;    
        default:
            protocol_str = "unknown";
            param_str = "";
    }
    
    // Format as "protocol param"
    len = strlen(protocol_str) + strlen(param_str) + 2; // +1 for space, +1 for null terminator
    combined_str = ValkeyModule_Alloc(len);
    if (combined_str) {
        snprintf(combined_str, len, "%s %s", protocol_str, param_str);
        ValkeyModuleString *result = ValkeyModule_CreateString(NULL, combined_str, strlen(combined_str));
        ValkeyModule_Free(combined_str);
        return result;
    }
    
    // Fallback if allocation fails
    return ValkeyModule_CreateString(NULL, protocol_str, strlen(protocol_str));
}

int setAuditProtocol(const char *name, ValkeyModuleString *new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    size_t len;
    const char *input = ValkeyModule_StringPtrLen(new_val, &len);
    
    // Trim whitespace from input
    while (len > 0 && (*input == ' ' || *input == '\t' || *input == '\n' || *input == '\r')) {
        input++;
        len--;
    }
    while (len > 0 && (input[len-1] == ' ' || input[len-1] == '\t' || input[len-1] == '\n' || input[len-1] == '\r')) {
        len--;
    }
    
    // Process based on protocol type
    if (len >= 5 && strncasecmp(input, "file ", 5) == 0) {
        ValkeyModule_Log(NULL, "notice", "Audit: Matched file protocol");
        const char *filepath = input + 5;
        
        // Close existing connections
        if (config.protocol == AUDIT_PROTOCOL_FILE && config.file_fd != -1) {
            close(config.file_fd);
            config.file_fd = -1;
            audit_metrics_set_status(AUDIT_PROTOCOL_FILE, AUDIT_STATUS_DISCONNECTED);
        } else if (config.protocol == AUDIT_PROTOCOL_SYSLOG) {
            closelog();
            audit_metrics_set_status(AUDIT_PROTOCOL_SYSLOG, AUDIT_STATUS_DISCONNECTED);
        } else if (config.protocol == AUDIT_PROTOCOL_TCP && config.tcp_socket != -1) {
            close(config.tcp_socket);
            config.tcp_socket = -1;
            audit_metrics_set_status(AUDIT_PROTOCOL_TCP, AUDIT_STATUS_DISCONNECTED);
        }
        
        // Free existing file_path if any
        if (config.file_path) {
            ValkeyModule_Free(config.file_path); 
            config.file_path = NULL;
        }
        
        // Free existing TCP host if any
        if (config.tcp_host) {
            ValkeyModule_Free(config.tcp_host);
            config.tcp_host = NULL;
        }
        
        // Create a new copy of the filepath
        config.file_path = ValkeyModule_Strdup(filepath); 
        if (!config.file_path) {
            *err = ValkeyModule_CreateString(NULL, "ERR Memory allocation failed", 27);
            return VALKEYMODULE_ERR;
        }
        
        // Update config
        config.protocol = AUDIT_PROTOCOL_FILE;

        // Open the file
        config.file_fd = open(config.file_path, O_WRONLY | O_APPEND | O_CREAT, 0644);
        if (config.file_fd == -1) {
            char error_msg[256];
            snprintf(error_msg, sizeof(error_msg),
                    "ERR Failed to open audit log file '%s': %s (Check that directory exists)",
                    config.file_path, strerror(errno));
            *err = ValkeyModule_CreateString(NULL, error_msg, strlen(error_msg));
            audit_metrics_set_status(AUDIT_PROTOCOL_FILE, AUDIT_STATUS_ERROR);
            config.protocol_ready = 0;
            return VALKEYMODULE_ERR;
        } else {
            audit_metrics_set_status(AUDIT_PROTOCOL_FILE, AUDIT_STATUS_CONNECTED);
            config.protocol_ready = 1;
        }

        return VALKEYMODULE_OK;
    }
    else if (len >= 7 && strncasecmp(input, "syslog ", 7) == 0) {
        ValkeyModule_Log(NULL, "notice", "Audit: Matched syslog protocol");
        const char *facility_str = input + 7;
        int facility = LOG_LOCAL0;  // Default
        
        // Simple facility mapping
        if (strcasecmp(facility_str, "local0") == 0) facility = LOG_LOCAL0;
        else if (strcasecmp(facility_str, "local1") == 0) facility = LOG_LOCAL1;
        else if (strcasecmp(facility_str, "local2") == 0) facility = LOG_LOCAL2;
        else if (strcasecmp(facility_str, "local3") == 0) facility = LOG_LOCAL3;
        else if (strcasecmp(facility_str, "local4") == 0) facility = LOG_LOCAL4;
        else if (strcasecmp(facility_str, "local5") == 0) facility = LOG_LOCAL5;
        else if (strcasecmp(facility_str, "local6") == 0) facility = LOG_LOCAL6;
        else if (strcasecmp(facility_str, "local7") == 0) facility = LOG_LOCAL7;
        else if (strcasecmp(facility_str, "user") == 0) facility = LOG_USER;
        else if (strcasecmp(facility_str, "daemon") == 0) facility = LOG_DAEMON;
        else {
            *err = ValkeyModule_CreateString(NULL, "ERR Invalid syslog facility", 27);
            return VALKEYMODULE_ERR;
        }
        
        // Close existing connections
        if (config.protocol == AUDIT_PROTOCOL_FILE && config.file_fd != -1) {
            close(config.file_fd);
            config.file_fd = -1;
            audit_metrics_set_status(AUDIT_PROTOCOL_FILE, AUDIT_STATUS_DISCONNECTED);
        } else if (config.protocol == AUDIT_PROTOCOL_SYSLOG) {
            closelog();
            audit_metrics_set_status(AUDIT_PROTOCOL_SYSLOG, AUDIT_STATUS_DISCONNECTED);
        } else if (config.protocol == AUDIT_PROTOCOL_TCP && config.tcp_socket != -1) {
            close(config.tcp_socket);
            config.tcp_socket = -1;
            audit_metrics_set_status(AUDIT_PROTOCOL_TCP, AUDIT_STATUS_DISCONNECTED);
        }
        
        // Free existing file_path if any
        if (config.file_path) {
            ValkeyModule_Free(config.file_path);
            config.file_path = NULL;
        }
        
        // Free existing TCP host if any
        if (config.tcp_host) {
            ValkeyModule_Free(config.tcp_host);
            config.tcp_host = NULL;
        }
        
        // Update config
        config.protocol = AUDIT_PROTOCOL_SYSLOG;
        config.syslog_facility = facility;
        
        // Initialize syslog
        openlog("valkey-audit", LOG_PID, config.syslog_facility);
        audit_metrics_set_status(AUDIT_PROTOCOL_SYSLOG, AUDIT_STATUS_CONNECTED);
        config.protocol_ready = 1;

        return VALKEYMODULE_OK;
    }
    else if (len >= 4 && strncasecmp(input, "tcp ", 4) == 0) {
        ValkeyModule_Log(NULL, "notice", "Audit: Matched TCP protocol");
        const char *host_port = input + 4;
        size_t host_port_len = len - 4;
        
        // Find colon in the remaining string
        const char *colon_pos = NULL;
        for (size_t i = 0; i < host_port_len; i++) {
            if (host_port[i] == ':') {
                colon_pos = host_port + i;
                break;
            }
        }
        
        if (!colon_pos) {
            *err = ValkeyModule_CreateString(NULL, "ERR TCP format must be 'tcp host:port'", 38);
            return VALKEYMODULE_ERR;
        }
        
        // Extract host
        size_t host_len = colon_pos - host_port;
        if (host_len == 0) {
            *err = ValkeyModule_CreateString(NULL, "ERR TCP host cannot be empty", 28);
            return VALKEYMODULE_ERR;
        }
        
        char *host = ValkeyModule_Alloc(host_len + 1);
        if (!host) {
            *err = ValkeyModule_CreateString(NULL, "ERR Memory allocation failed", 27);
            return VALKEYMODULE_ERR;
        }
        strncpy(host, host_port, host_len);
        host[host_len] = '\0';
        
        // Extract port
        const char *port_str = colon_pos + 1;
        int port = atoi(port_str);
        if (port <= 0 || port > 65535) {
            ValkeyModule_Free(host);
            *err = ValkeyModule_CreateString(NULL, "ERR Invalid port number", 23);
            return VALKEYMODULE_ERR;
        }
        
        ValkeyModule_Log(NULL, "notice", "Audit: TCP parsed: host='%s', port=%d", host, port);
        
        // Close existing connections
        if (config.protocol == AUDIT_PROTOCOL_FILE && config.file_fd != -1) {
            close(config.file_fd);
            config.file_fd = -1;
        } else if (config.protocol == AUDIT_PROTOCOL_SYSLOG) {
            closelog();
        } else if (config.protocol == AUDIT_PROTOCOL_TCP && config.tcp_socket != -1) {
            close(config.tcp_socket);
            config.tcp_socket = -1;
        }
        
        // Free existing paths/hosts
        if (config.file_path) {
            ValkeyModule_Free(config.file_path);
            config.file_path = NULL;
        }
        if (config.tcp_host) {
            ValkeyModule_Free(config.tcp_host);
            config.tcp_host = NULL;
        }
        
        // Update config
        config.protocol = AUDIT_PROTOCOL_TCP;
        config.tcp_host = host;
        config.tcp_port = port;
        config.tcp_socket = -1; // Will be connected on first use
        config.protocol_ready = 1;

        ValkeyModule_Log(NULL, "notice", "Audit: TCP protocol configured successfully");
        return VALKEYMODULE_OK;
    }
    else {
        ValkeyModule_Log(NULL, "notice", "Audit: No protocol matched, input was: '%.*s'", (int)len, input);
        *err = ValkeyModule_CreateString(NULL, "ERR Unknown protocol. Use 'file <path>', 'syslog <facility>', or 'tcp <host:port>'", 84);
        return VALKEYMODULE_ERR;
    }
}

// Format
ValkeyModuleString *getAuditFormat(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    const char *formatString;
    
    // Use the format from the config struct
    switch(config.format) {
        case FORMAT_TEXT:
            formatString = "text";
            break;
        case FORMAT_JSON:
            formatString = "json";
            break;
        case FORMAT_CSV:
            formatString = "csv";
            break;
        default:
            formatString = "unknown";
    }
    
    return ValkeyModule_CreateString(NULL, formatString, strlen(formatString));
}

int setAuditFormat(const char *name, ValkeyModuleString *new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    size_t len;
    const char *format = ValkeyModule_StringPtrLen(new_val, &len);
    
    if (strcasecmp(format, "text") == 0) {
        config.format = FORMAT_TEXT;
        if (loglevel_debug) {
            printf("Audit: format set to TEXT\n");
        }
        return VALKEYMODULE_OK;
    } else if (strcasecmp(format, "json") == 0) {
        config.format = FORMAT_JSON;
        if (loglevel_debug) {
            printf("Audit: format set to JSON\n");
        }
        return VALKEYMODULE_OK;
    } else if (strcasecmp(format, "csv") == 0) {
        config.format = FORMAT_CSV;
        if (loglevel_debug) {
            printf("Audit: format set to CSV\n");
        }
        return VALKEYMODULE_OK;
    } else {
        // Create error message
        *err = ValkeyModule_CreateString(NULL, "ERR Unknown format. Use 'text', 'json', or 'csv'", 48);
        return VALKEYMODULE_ERR;
    }
}

// Events
ValkeyModuleString *getAuditEvents(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    char event_str[512] = "";  // Increased size for custom categories
    int pos = 0;
    
    if (config.event_mask == 0) {
        strcpy(event_str, "none");
    } else {
        // Check for all events (built-in only, not custom)
        const int all_builtin_events = EVENT_CONNECTIONS | EVENT_AUTH | EVENT_CONFIG | EVENT_KEYS | EVENT_OTHER;
        
        // Check if only built-in events are set and they're all set
        uint32_t custom_bits = config.event_mask & ~all_builtin_events;
        if (custom_bits == 0 && (config.event_mask & all_builtin_events) == all_builtin_events) {
            strcpy(event_str, "all");
        } else {
            // Build string with built-in events
            if (config.event_mask & EVENT_CONNECTIONS) 
                pos += snprintf(event_str + pos, sizeof(event_str) - pos, "connections,");
        
            if (config.event_mask & EVENT_AUTH) 
                pos += snprintf(event_str + pos, sizeof(event_str) - pos, "auth,");
        
            if (config.event_mask & EVENT_CONFIG) 
                pos += snprintf(event_str + pos, sizeof(event_str) - pos, "config,");
        
            if (config.event_mask & EVENT_KEYS) 
                pos += snprintf(event_str + pos, sizeof(event_str) - pos, "keys,");

            if (config.event_mask & EVENT_OTHER) 
                pos += snprintf(event_str + pos, sizeof(event_str) - pos, "other,");

            // Add custom categories
            CustomCategory *cat = custom_categories_head;
            while (cat && pos < sizeof(event_str) - 1) {
                if (config.event_mask & cat->bitmask) { 
                    pos += snprintf(event_str + pos, sizeof(event_str) - pos, "%s,", cat->name);
                }
                cat = cat->next;
            }

            // Remove trailing comma
            if (pos > 0 && event_str[pos - 1] == ',') {
                event_str[pos - 1] = '\0';
            }
        }
    }
   
    return ValkeyModule_CreateString(NULL, event_str, strlen(event_str));
}

int setAuditEvents(const char *name, ValkeyModuleString *new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    size_t len;
    const char *events_input = ValkeyModule_StringPtrLen(new_val, &len);
    
    // Allocate space for parsing
    char *events_copy = ValkeyModule_Alloc(len + 1);
    if (!events_copy) {
        *err = ValkeyModule_CreateString(NULL, "ERR Memory allocation failed", 27);
        return VALKEYMODULE_ERR;
    }
    memcpy(events_copy, events_input, len);
    events_copy[len] = '\0';
    
    // Process special keywords "all" or "none"
    if (strcasecmp(events_copy, "all") == 0) {
        // "all" sets all built-in events, but NOT custom categories
        config.event_mask = EVENT_CONNECTIONS | EVENT_AUTH | EVENT_CONFIG | EVENT_KEYS | EVENT_OTHER;
        if (loglevel_debug) {
            printf("Audit: events set to all (built-in events only)\n");
        }
        ValkeyModule_Free(events_copy);
        return VALKEYMODULE_OK;
    } else if (strcasecmp(events_copy, "none") == 0) {
        config.event_mask = 0;
        if (loglevel_debug) {
            printf("Audit: events set to none\n");
        }
        ValkeyModule_Free(events_copy);
        return VALKEYMODULE_OK;
    }
    
    // Otherwise, process individual event types separated by commas
    uint32_t new_mask = 0;  // ✅ Changed from int to uint32_t to match config.event_mask
    char event_str[512] = "";
    int event_str_pos = 0;
    char *token, *saveptr;
    
    token = strtok_r(events_copy, ",", &saveptr);
    while (token) {
        // Trim leading and trailing spaces
        while (*token == ' ') token++;
        char *end = token + strlen(token) - 1;
        while (end > token && *end == ' ') *end-- = '\0';
        
        // Check built-in event types
        int matched = 0;
        
        if (strcasecmp(token, "connections") == 0) {
            new_mask |= EVENT_CONNECTIONS;
            event_str_pos += snprintf(event_str + event_str_pos, 
                                     sizeof(event_str) - event_str_pos, 
                                     "connections,");
            matched = 1;
        } else if (strcasecmp(token, "auth") == 0) {
            new_mask |= EVENT_AUTH;
            event_str_pos += snprintf(event_str + event_str_pos, 
                                     sizeof(event_str) - event_str_pos, 
                                     "auth,");
            matched = 1;
        } else if (strcasecmp(token, "config") == 0) {
            new_mask |= EVENT_CONFIG;
            event_str_pos += snprintf(event_str + event_str_pos, 
                                     sizeof(event_str) - event_str_pos, 
                                     "config,");
            matched = 1;
        } else if (strcasecmp(token, "keys") == 0) {
            new_mask |= EVENT_KEYS;
            event_str_pos += snprintf(event_str + event_str_pos, 
                                     sizeof(event_str) - event_str_pos, 
                                     "keys,");
            matched = 1;
        } else if (strcasecmp(token, "other") == 0) {
            new_mask |= EVENT_OTHER;
            event_str_pos += snprintf(event_str + event_str_pos, 
                                     sizeof(event_str) - event_str_pos, 
                                     "other,");
            matched = 1;
        } else {
            // Not a built-in event, check custom categories
            CustomCategory *cat = custom_categories_head;
            while (cat) {
                if (strcasecmp(cat->name, token) == 0) {
                    new_mask |= cat->bitmask;  
                    event_str_pos += snprintf(event_str + event_str_pos, 
                                             sizeof(event_str) - event_str_pos, 
                                             "%s,", cat->name);
                    matched = 1;
                    break;
                }
                cat = cat->next;
            }
        }
        
        if (!matched) {
            ValkeyModule_Free(events_copy);
            char error_msg[256];
            snprintf(error_msg, sizeof(error_msg), 
                     "ERR Unknown event type '%s'. Valid types: connections, auth, config, keys, other, or custom category names", 
                     token);
            *err = ValkeyModule_CreateString(NULL, error_msg, strlen(error_msg));
            return VALKEYMODULE_ERR;
        }
        
        token = strtok_r(NULL, ",", &saveptr);
    }
    
    // Remove trailing comma
    if (event_str_pos > 0 && event_str[event_str_pos - 1] == ',') {
        event_str[event_str_pos - 1] = '\0';
    }
    
    config.event_mask = new_mask;
    
    if (loglevel_debug) {
        printf("Audit: events=%s\n", event_str);
    }
    
    ValkeyModule_Free(events_copy);
    return VALKEYMODULE_OK;
}

// Payload
int getAuditPayloadDisable(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    return config.disable_payload;
}

int setAuditPayloadDisable(const char *name, int new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    VALKEYMODULE_NOT_USED(err);
    config.disable_payload = new_val;
    
    char details[32];
    snprintf(details, sizeof(details), "disable=%s", new_val ? "yes" : "no");
    if (loglevel_debug) {
        printf("Audit: payload set %s\n", details);
    }
    
    return VALKEYMODULE_OK;
}

long long getAuditWriteBatchSize(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    return (long long)__atomic_load_n(&config.write_batch_size, __ATOMIC_RELAXED);
}

int setAuditWriteBatchSize(const char *name, long long new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    VALKEYMODULE_NOT_USED(err);
    /* Read by the writer thread at the start of every batch */
    __atomic_store_n(&config.write_batch_size, (size_t)new_val, __ATOMIC_RELAXED);
    return VALKEYMODULE_OK;
}

long long getAuditWriterLingerMs(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    return __atomic_load_n(&config.writer_linger_ms, __ATOMIC_RELAXED);
}

int setAuditWriterLingerMs(const char *name, long long new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    VALKEYMODULE_NOT_USED(err);
    /* Read by the writer thread each time the ring is empty */
    __atomic_store_n(&config.writer_linger_ms, (int)new_val, __ATOMIC_RELAXED);
    return VALKEYMODULE_OK;
}

int getAuditBufferFullPolicy(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    return config.buffer_full_policy;
}

int setAuditBufferFullPolicy(const char *name, int val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    VALKEYMODULE_NOT_USED(err);
    config.buffer_full_policy = val;
    return VALKEYMODULE_OK;
}

long long getAuditBufferFullTimeoutMs(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    return config.buffer_full_timeout_ms;
}

int setAuditBufferFullTimeoutMs(const char *name, long long new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    VALKEYMODULE_NOT_USED(err);
    config.buffer_full_timeout_ms = (int)new_val;
    return VALKEYMODULE_OK;
}

long long getAuditPayloadMaxSize(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    return config.max_payload_size;
}

int setAuditPayloadMaxSize(const char *name, long long new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    if (new_val < 0) {
        *err = ValkeyModule_CreateString(NULL, "ERR Invalid size. Must be a positive number", 44);
        return VALKEYMODULE_ERR;
    }
    
    config.max_payload_size = (size_t)new_val;
    
    char details[64];
    snprintf(details, sizeof(details), "maxsize=%zu", config.max_payload_size);
    if (loglevel_debug) {
        printf("Audit: payload set %s\n", details);
    }
    
    return VALKEYMODULE_OK;
}

// Enabled
int getAuditEnabled(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    return config.enabled;
}

int setAuditEnabled(const char *name, int new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    VALKEYMODULE_NOT_USED(err);
    config.enabled = new_val;
    return VALKEYMODULE_OK;
}

// Config cmd auditing enabled
int getAuditAlwaysAuditConfig(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    return config.always_audit_config;
}

int setAuditAlwaysAuditConfig(const char *name, int new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    VALKEYMODULE_NOT_USED(err);
    config.always_audit_config = new_val;

    if (config.always_audit_config) {
        if (loglevel_debug) {
            printf("Audit: always_audit_config set to yes\n");
        }
        return VALKEYMODULE_OK;
    } else {
        if (loglevel_debug) {
            printf("Audit: always_audit_config set to no\n");
        }
        return VALKEYMODULE_OK;
    }

    return VALKEYMODULE_OK;   
}

// Exclusion
ValkeyModuleString *getAuditExclusionRules(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    size_t bufsize = 1024;
    char *buffer = ValkeyModule_Alloc(bufsize);
    if (buffer == NULL) {
        return ValkeyModule_CreateString(NULL, "", 0);
    }
    
    // Build comma-separated list
    buffer[0] = '\0';
    size_t pos = 0;  // Track current position in buffer
    int first = 1;
    ExclusionRule *current = exclusion_rules_head;
    
    while (current != NULL) {
        // Calculate the length needed for this rule entry
        size_t username_len = current->username ? strlen(current->username) : 0;
        size_t ip_len = current->ip_address ? strlen(current->ip_address) : 0;
        size_t entry_len = username_len + ip_len + 2; // +2 for potential @ and comma
        
        // Check if we need to resize the buffer
        if (pos + entry_len + 1 >= bufsize) {
            bufsize *= 2;
            char *new_buffer = ValkeyModule_Realloc(buffer, bufsize);
            if (new_buffer == NULL) {
                ValkeyModule_Free(buffer);
                return ValkeyModule_CreateString(NULL, "", 0);
            }
            buffer = new_buffer;
        }
        
        // Add comma if not the first item
        if (!first) {
            pos += snprintf(buffer + pos, bufsize - pos, ",");
        } else {
            first = 0;
        }
        
        // Add the rule in format "username@ip" or just "username" or "@ip"
        if (current->username) {
            pos += snprintf(buffer + pos, bufsize - pos, "%s", current->username);
        }
        
        if (current->ip_address) {
            pos += snprintf(buffer + pos, bufsize - pos, "@%s", current->ip_address);
        } else if (!current->username) {
            // Edge case: if both are NULL (shouldn't happen)
            pos += snprintf(buffer + pos, bufsize - pos, "@");
        }
        
        current = current->next;
    }
    
    ValkeyModuleString *result = ValkeyModule_CreateString(NULL, buffer, strlen(buffer));
    ValkeyModule_Free(buffer);
    
    return result;
}

int setAuditExclusionRules(const char *name, ValkeyModuleString *new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    VALKEYMODULE_NOT_USED(err);

    size_t len;
    const char *new_list = ValkeyModule_StringPtrLen(new_val, &len);
    
    // Update the exclusion rules
    updateExclusionRules(new_list);
    
    // Log the event with truncation for very long lists
    char details[200];
    if (len < 180) {
        snprintf(details, sizeof(details), "excluderules=%s", new_list);
    } else {
        // Truncate long lists in the log
        char truncated[180];
        snprintf(truncated, 177, "%s", new_list);
        truncated[176] = '\0';
        strcat(truncated, "...");
        snprintf(details, sizeof(details), "excluderules=%s", truncated);
    }
    
    if (loglevel_debug) {
        printf("Audit: %s\n", details);
    }

    return VALKEYMODULE_OK;
}

// TCP
// TCP Host getter and setter
ValkeyModuleString *getAuditTcpHost(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    const char *host = config.tcp_host ? config.tcp_host : "";
    return ValkeyModule_CreateString(NULL, host, strlen(host));
}

int setAuditTcpHost(const char *name, ValkeyModuleString *new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    size_t len;
    const char *host = ValkeyModule_StringPtrLen(new_val, &len);
    
    // Free existing host if allocated
    if (config.tcp_host) {
        ValkeyModule_Free(config.tcp_host);  
    }
    
    // Allocate and copy new host
    if (len > 0) {
        config.tcp_host = ValkeyModule_Alloc(len + 1);
        if (!config.tcp_host) {
            *err = ValkeyModule_CreateString(NULL, "ERR Failed to allocate memory for TCP host", 41);
            return VALKEYMODULE_ERR;
        }
        memcpy(config.tcp_host, host, len);
        config.tcp_host[len] = '\0';
    } else {
        config.tcp_host = NULL;
    }
    
    if (loglevel_debug) {
        printf("Audit: tcp_host set to %s\n", host);
    }

    return VALKEYMODULE_OK;
}

// TCP Port getter and setter
long long getAuditTcpPort(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    return (long long)config.tcp_port;
}

int setAuditTcpPort(const char *name, long long val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    if (val < 1 || val > 65535) {
        *err = ValkeyModule_CreateString(NULL, "Port must be between 1 and 65535", -1);
        return VALKEYMODULE_ERR;
    }
    
    config.tcp_port = (int)val;
    char audit_msg[64];
    snprintf(audit_msg, sizeof(audit_msg), "tcp_port=%d", config.tcp_port);
    if (loglevel_debug) {
        printf("Audit: %s\n", audit_msg);
    }

    return VALKEYMODULE_OK;
}

// TCP Timeout getter and setter
long long getAuditTcpTimeout(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    return (long long)config.tcp_timeout_ms;
}

int setAuditTcpTimeout(const char *name, long long val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    if (val < 100 || val > 60000) {
        *err = ValkeyModule_CreateString(NULL, "ERR TCP timeout must be between 100 and 60000 milliseconds", 58);
        return VALKEYMODULE_ERR;
    }
    
    config.tcp_timeout_ms = (int)val;
    
    char audit_msg[64];
    snprintf(audit_msg, sizeof(audit_msg), "tcp_timeout_ms=%d", config.tcp_timeout_ms);
    if (loglevel_debug) {
        printf("Audit: %s\n", audit_msg);
    }

    return VALKEYMODULE_OK;
}

// TCP Retry Interval getter and setter
long long getAuditTcpRetryInterval(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);

    return (long long)config.tcp_retry_interval_ms;
}

int setAuditTcpRetryInterval(const char *name, long long interval, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    if (interval < 100 || interval > 300000) {
        *err = ValkeyModule_CreateString(NULL, "ERR TCP retry interval must be between 100 and 300000 milliseconds", 66);
        return VALKEYMODULE_ERR;
    }
    
    config.tcp_retry_interval_ms = (int)interval;
    
    char audit_msg[64];
    snprintf(audit_msg, sizeof(audit_msg), "tcp_retry_interval_ms=%d", config.tcp_retry_interval_ms);
    
    if (loglevel_debug) {
        printf("Audit: %s\n", audit_msg);
    }
    return VALKEYMODULE_OK;
}

// TCP Max Retries getter and setter
long long getAuditTcpMaxRetries(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    return (long long)config.tcp_max_retries;
}

int setAuditTcpMaxRetries(const char *name, long long retries, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
   
   if (retries < 0 || retries > 100) {
        *err = ValkeyModule_CreateString(NULL, "ERR TCP max retries must be between 0 and 100", 45);
        return VALKEYMODULE_ERR;
    }
    
    config.tcp_max_retries = (int)retries;
    
    char audit_msg[64];
    snprintf(audit_msg, sizeof(audit_msg), "tcp_max_retries=%d", config.tcp_max_retries);
    if (loglevel_debug) {
        printf("Audit: %s\n", audit_msg);
    }
    return VALKEYMODULE_OK;
}

// TCP Reconnect On Failure getter and setter
int getAuditTcpReconnectOnFailure(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    return config.tcp_reconnect_on_failure;
}

int setAuditTcpReconnectOnFailure(const char *name, int new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    VALKEYMODULE_NOT_USED(err);

    config.tcp_reconnect_on_failure = new_val;
    
    if (config.tcp_reconnect_on_failure) {
        if (loglevel_debug) {
            printf("Audit: tcp_reconnect_on_failure set to yes\n");
        }

        return VALKEYMODULE_OK;
    } else {
        if (loglevel_debug) {
            printf("Audit: tcp_reconnect_on_failure set to no\n");
        }
        return VALKEYMODULE_OK;
    }
}

// TCP Buffer On Disconnect getter and setter
int getAuditTcpBufferOnDisconnect(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    return config.tcp_buffer_on_disconnect;
}

int setAuditTcpBufferOnDisconnect(const char *name, int new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    VALKEYMODULE_NOT_USED(err);

    config.tcp_buffer_on_disconnect = new_val;
    
    if (config.tcp_buffer_on_disconnect) {
        if (loglevel_debug) {
            printf("Audit: tcp_buffer_on_disconnect set to yes\n");
        }
        return VALKEYMODULE_OK;
    } else {
        if (loglevel_debug) {
            printf("Audit: tcp_buffer_on_disconnect set to no\n");
        }
        return VALKEYMODULE_OK;
    }
}

// audit.buffer_size (numeric, immutable, accepts memory units such as 64mb)
long long getAuditBufferSize(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);

    return (long long)config.buffer_size;
}

int setAuditBufferSize(const char *name, long long new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);

    // The config is registered IMMUTABLE, so the server only calls this while
    // the module loads, before initAuditLog() allocates the buffer. Refuse a
    // change after that point rather than silently ignoring it.
    if (config.buffer != NULL) {
        const char *msg = "ERR audit.buffer_size can only be set at startup";
        *err = ValkeyModule_CreateString(NULL, msg, strlen(msg));
        return VALKEYMODULE_ERR;
    }

    // The server enforces AUDIT_BUFFER_SIZE_MIN..AUDIT_BUFFER_SIZE_MAX.
    config.buffer_size = (size_t)new_val;

    if (loglevel_debug) {
        printf("Audit: buffer_size set to %zu\n", config.buffer_size);
    }

    return VALKEYMODULE_OK;
}

// Ignore internal clients setter and getter
int getIgnoreInternalClients(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    return config.ignore_internal_clients;
}

int setIgnoreInternalClients(const char *name, int new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    VALKEYMODULE_NOT_USED(err);

    config.ignore_internal_clients = new_val;
    
    if (config.ignore_internal_clients) {
        if (loglevel_debug) {
            printf("Audit: ignore_internal_clients set to yes\n");
        }

        return VALKEYMODULE_OK;
    } else {
        if (loglevel_debug) {
            printf("Audit: ignore_internal_clients set to no\n");
        }
        return VALKEYMODULE_OK;
    }
}

// Command result mode getter/setter
ValkeyModuleString *getAuditCommandResultMode(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    const char *modeString = (config.command_result_mode == RESULT_MODE_ALL) ? "all" : "failures";
    return ValkeyModule_CreateString(NULL, modeString, strlen(modeString));
}

int setAuditCommandResultMode(const char *name, ValkeyModuleString *new_val, void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    size_t len;
    const char *mode = ValkeyModule_StringPtrLen(new_val, &len);

    if (strcasecmp(mode, "all") == 0) {
        config.command_result_mode = RESULT_MODE_ALL;
        if (loglevel_debug) {
            printf("Audit: command_result_mode set to ALL (requires module reload to subscribe to success events)\n");
        }
        return VALKEYMODULE_OK;
    } else if (strcasecmp(mode, "failures") == 0) {
        config.command_result_mode = RESULT_MODE_FAILURES;
        if (loglevel_debug) {
            printf("Audit: command_result_mode set to FAILURES\n");
        }
        return VALKEYMODULE_OK;
    }

    static const char err_msg[] = "Invalid command_result_mode. Use 'all' or 'failures'. Requires module reload to take full effect.";
    *err = ValkeyModule_CreateString(NULL, err_msg, sizeof(err_msg) - 1);
    return VALKEYMODULE_ERR;
}

// ===== audit.exclude_commands =====
ValkeyModuleString *getAuditExcludeCommands(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    char buffer[4096] = "";
    size_t pos = 0;
    int first = 1;
    
    // Add user-defined excluded commands
    for (int i = 0; i < user_command_count; i++) {
        if (user_commands[i] && user_commands[i]->filter_action == FILTER_EXCLUDE) {
            if (!first) {
                pos += snprintf(buffer + pos, sizeof(buffer) - pos, ",");
            }
            pos += snprintf(buffer + pos, sizeof(buffer) - pos, "%s", user_commands[i]->name);
            first = 0;
        }
    }
    
    return ValkeyModule_CreateString(NULL, buffer, strlen(buffer));
}

int setAuditExcludeCommands(const char *name, ValkeyModuleString *new_val, 
                            void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    size_t len;
    const char *commands_csv = ValkeyModule_StringPtrLen(new_val, &len);
    
    // Clear all existing exclusions first
    freeUserCommands();
    
    if (len == 0 || strcasecmp(commands_csv, "none") == 0) {
        // Just clearing - we're done
        if (loglevel_debug) {
            printf("Audit: exclude_commands cleared\n");
        }
        return VALKEYMODULE_OK;
    }
    
    // Parse comma-separated list
    char *copy = ValkeyModule_Alloc(len + 1);
    if (!copy) {
        *err = ValkeyModule_CreateString(NULL, "ERR: Memory allocation failed", -1);
        return VALKEYMODULE_ERR;
    }
    memcpy(copy, commands_csv, len);
    copy[len] = '\0';
    
    char *saveptr;
    char *token = strtok_r(copy, ",", &saveptr);
    
    while (token) {
        // Trim whitespace
        while (*token == ' ' || *token == '\t') token++;
        char *end = token + strlen(token) - 1;
        while (end > token && (*end == ' ' || *end == '\t')) *end-- = '\0';
        
        if (strlen(token) > 0) {
            // Validate command name
            int valid = 1;
            for (const char *p = token; *p; p++) {
                if (!isalnum(*p) && *p != '-' && *p != '_' && *p != '*') {
                    valid = 0;
                    break;
                }
            }
            
            if (!valid) {
                char error_msg[128];
                snprintf(error_msg, sizeof(error_msg), 
                         "ERR: Invalid command name '%s'", token);
                *err = ValkeyModule_CreateString(NULL, error_msg, -1);
                ValkeyModule_Free(copy);
                // Rollback: clear what we added
                freeUserCommands();
                return VALKEYMODULE_ERR;
            }
            
            // Add to hash table (use 0,0,0 for key positions since we're excluding)
            if (addOrUpdateUserCommand(token, 0, 0, 0, FILTER_EXCLUDE, 0) != VALKEYMODULE_OK) {
                *err = ValkeyModule_CreateString(NULL, 
                    "ERR: Failed to add command (table may be full)", -1);
                ValkeyModule_Free(copy);
                // Rollback: clear what we added
                freeUserCommands();
                return VALKEYMODULE_ERR;
            }
        }
        
        token = strtok_r(NULL, ",", &saveptr);
    }
    
    ValkeyModule_Free(copy);
    
    if (loglevel_debug) {
        printf("Audit: exclude_commands set to %s\n", commands_csv);
    }
    
    return VALKEYMODULE_OK;
}
// ===== audit.prefix_filter =====
ValkeyModuleString *getAuditPrefixFilter(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    char buffer[4096] = "";
    size_t pos = 0;
    int first = 1;
    
    // Iterate through all prefix lengths
    for (int len = 1; len <= MAX_PREFIX_LENGTH; len++) {
        PrefixFilter *filter = prefix_filters_by_length[len];
        while (filter) {
            if (!first) {
                pos += snprintf(buffer + pos, sizeof(buffer) - pos, ",");
            }
            
            // Add action prefix
            if (filter->filter_action == FILTER_EXCLUDE) {
                pos += snprintf(buffer + pos, sizeof(buffer) - pos, "!");
            }
            
            pos += snprintf(buffer + pos, sizeof(buffer) - pos, "%s*", filter->prefix);
            first = 0;
            
            filter = filter->next;
        }
    }
    
    return ValkeyModule_CreateString(NULL, buffer, strlen(buffer));
}

int setAuditPrefixFilter(const char *name, ValkeyModuleString *new_val, 
                         void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    size_t len;
    const char *prefixes_csv = ValkeyModule_StringPtrLen(new_val, &len);
    
    // Clear existing prefix filters
    freePrefixFilters();
    
    if (len == 0 || strcasecmp(prefixes_csv, "none") == 0) {
        return VALKEYMODULE_OK;
    }
    
    // Parse comma-separated list
    char *copy = ValkeyModule_Alloc(len + 1);
    if (!copy) {
        *err = ValkeyModule_CreateString(NULL, "ERR: Memory allocation failed", -1);
        return VALKEYMODULE_ERR;
    }
    memcpy(copy, prefixes_csv, len);
    copy[len] = '\0';
    
    char *saveptr;
    char *token = strtok_r(copy, ",", &saveptr);
    
    while (token) {
        // Trim whitespace
        while (*token == ' ' || *token == '\t') token++;
        char *end = token + strlen(token) - 1;
        while (end > token && (*end == ' ' || *end == '\t')) *end-- = '\0';
        
        if (strlen(token) > 0) {
            uint32_t filter_action = FILTER_AUDIT;
            
            // Check for exclusion prefix (!)
            if (token[0] == '!') {
                filter_action = FILTER_EXCLUDE;
                token++;  // Skip the '!'
            }
            
            // Validate prefix
            if (strlen(token) == 0 || strlen(token) > MAX_PREFIX_LENGTH) {
                char error_msg[128];
                snprintf(error_msg, sizeof(error_msg), 
                         "ERR: Invalid prefix length '%s'", token);
                *err = ValkeyModule_CreateString(NULL, error_msg, -1);
                ValkeyModule_Free(copy);
                return VALKEYMODULE_ERR;
            }
            
            if (addPrefixFilter(token, filter_action, 0) != VALKEYMODULE_OK) {
                *err = ValkeyModule_CreateString(NULL, 
                    "ERR: Failed to add prefix filter", -1);
                ValkeyModule_Free(copy);
                return VALKEYMODULE_ERR;
            }
        }
        
        token = strtok_r(NULL, ",", &saveptr);
    }
    
    ValkeyModule_Free(copy);
    
    if (loglevel_debug) {
        printf("Audit: prefix_filter set to %s\n", prefixes_csv);
    }
    
    return VALKEYMODULE_OK;
}

// ===== audit.custom_category =====
ValkeyModuleString *getAuditCustomCategory(const char *name, void *privdata) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    
    // Format: "category1:cmd1,cmd2;category2:cmd3,cmd4"
    char buffer[8192] = "";
    size_t pos = 0;
    
    CustomCategory *cat = custom_categories_head;
    int first_cat = 1;
    
    while (cat) {
        // Find commands in this category
        int first_cmd = 1;
        
        for (int i = 0; i < user_command_count; i++) {
            if (user_commands[i] && (user_commands[i]->custom_category & cat->bitmask)) {
                if (first_cmd) {
                    if (!first_cat) {
                        pos += snprintf(buffer + pos, sizeof(buffer) - pos, ";");
                    }
                    pos += snprintf(buffer + pos, sizeof(buffer) - pos, "%s:", cat->name);
                    first_cat = 0;
                    first_cmd = 0;
                } else {
                    pos += snprintf(buffer + pos, sizeof(buffer) - pos, ",");
                }
                pos += snprintf(buffer + pos, sizeof(buffer) - pos, "%s", user_commands[i]->name);
            }
        }
        
        cat = cat->next;
    }
    
    return ValkeyModule_CreateString(NULL, buffer, strlen(buffer));
}

int setAuditCustomCategory(const char *name, ValkeyModuleString *new_val, 
                           void *privdata, ValkeyModuleString **err) {
    VALKEYMODULE_NOT_USED(name);
    VALKEYMODULE_NOT_USED(privdata);
    VALKEYMODULE_NOT_USED(err);  // Don't use err at all
    
    size_t len;
    const char *category_spec = ValkeyModule_StringPtrLen(new_val, &len);
    
    if (len == 0 || strcasecmp(category_spec, "none") == 0) {
        // Clear custom categories
        freeCustomCategories();
        return VALKEYMODULE_OK;
    }
    
    // Parse format: "category_name:command1,command2,command3"
    char *copy = ValkeyModule_Alloc(len + 1);
    if (!copy) {
        return VALKEYMODULE_ERR;
    }
    memcpy(copy, category_spec, len);
    copy[len] = '\0';
    
    // Find the colon separator
    char *colon = strchr(copy, ':');
    if (!colon) {
        // REMOVED: *err = ValkeyModule_CreateString(NULL, ...)
        ValkeyModule_Free(copy);
        return VALKEYMODULE_ERR;
    }
    
    *colon = '\0';  // Split into category name and command list
    char *category_name = copy;
    char *commands = colon + 1;
    
    // Trim category name
    while (*category_name == ' ') category_name++;
    char *end = category_name + strlen(category_name) - 1;
    while (end > category_name && *end == ' ') *end-- = '\0';
    
    // Get or create category
    uint32_t category_bit = getOrCreateCategory(category_name);
    if (category_bit == 0) {
        // REMOVED: *err = ValkeyModule_CreateString(NULL, ...)
        ValkeyModule_Free(copy);
        return VALKEYMODULE_ERR;
    }
    
    // Parse command list
    char *saveptr;
    char *token = strtok_r(commands, ",", &saveptr);
    
    while (token) {
        // Trim whitespace
        while (*token == ' ' || *token == '\t') token++;
        end = token + strlen(token) - 1;
        while (end > token && (*end == ' ' || *end == '\t')) *end-- = '\0';
        
        if (strlen(token) > 0) {
            // Add or update command with this category
            if (addOrUpdateUserCommand(token, 0, 0, 0, FILTER_AUDIT, category_bit) != VALKEYMODULE_OK) {
                // REMOVED: *err = ValkeyModule_CreateString(NULL, ...)
                ValkeyModule_Free(copy);
                return VALKEYMODULE_ERR;
            }
        }
        
        token = strtok_r(NULL, ",", &saveptr);
    }
    
    ValkeyModule_Free(copy);
    
    if (loglevel_debug) {
        printf("Audit: custom_category '%s' set with %d commands\n", 
               category_name, user_command_count);
    }
    
    return VALKEYMODULE_OK;
}

/////  Callback functions  /////
// Client state change callback, used for connection auditing
void clientChangeCallback(ValkeyModuleCtx *ctx, ValkeyModuleEvent e, uint64_t sub, void *data) {
    VALKEYMODULE_NOT_USED(e);

    // Determine if we should log connection events, but always track clients for command auditing
    int log_connection = (config.enabled == 1) && (config.protocol_ready == 1) && (config.event_mask & EVENT_CONNECTIONS);

    ValkeyModuleClientInfo *ci = data;
    const char *event_type = (sub == VALKEYMODULE_SUBEVENT_CLIENT_CHANGE_CONNECTED) ?
                             "connection" : "disconnection";

    // Buffer for the audit message
    char buffer[1024];
    const char *username = "unknown"; // Default value
    char *temp_username = NULL;       // For tracking allocated memory

    if (sub == VALKEYMODULE_SUBEVENT_CLIENT_CHANGE_CONNECTED) {
        // Determine if client is internal using explicit flags (Valkey 9.1+).
        // FAKE = server-internal pseudo-client; PRIMARY/REPLICA = replication connections.
        // Fall back to "no entry in hash table" heuristic on older servers (flags will be 0).
        int is_internal = (ci->flags & (VALKEYMODULE_CLIENTINFO_FLAG_FAKE |
                                        VALKEYMODULE_CLIENTINFO_FLAG_PRIMARY |
                                        VALKEYMODULE_CLIENTINFO_FLAG_REPLICA)) != 0;

        // Client connected - get and store username
        ValkeyModuleString *user_str = ValkeyModule_GetClientUserNameById(ctx, ci->id);

        if (user_str != NULL) {
            size_t user_len;
            const char *user_ptr = ValkeyModule_StringPtrLen(user_str, &user_len);

            // Make a temporary copy for our use in this function
            temp_username = ValkeyModule_Alloc(user_len + 1);
            if (temp_username == NULL) {
                // Handle memory allocation failure
                ValkeyModule_Log(ctx, "warning", "Failed to allocate memory for username");
                ValkeyModule_FreeString(ctx, user_str);
                return; // Or some other error handling
            }

            snprintf(temp_username, user_len + 1, "%s", user_ptr);
            temp_username[user_len] = '\0'; // Null-terminate the copy
            username = temp_username;       // Use our copy for the audit message

            // Check if client should be excluded: explicit internal flag or exclusion rules
            int no_audit = (config.ignore_internal_clients && is_internal)
                           || isClientExcluded(username, ci->addr);

            // Store username and IP in hash table
            storeClientInfo(ci->id, username, ci->addr, ci->port, no_audit);

            ValkeyModule_FreeString(ctx, user_str);
        } else {
            // Handle error cases
            if (errno == ENOENT) {
                username = "non-existent-client";
            } else if (errno == ENOTSUP) {
                username = "no-acl-user";
            } else {
                // Default case for other errors
                username = "unknown-error";
                ValkeyModule_Log(ctx, "warning", "Unknown error getting client username: %d", errno);
            }

            // Store placeholder in hash table with IP address
            int no_audit = (config.ignore_internal_clients && is_internal);
            storeClientInfo(ci->id, username, ci->addr, ci->port, no_audit);
        }
    } else if (sub == VALKEYMODULE_SUBEVENT_CLIENT_CHANGE_DISCONNECTED) {
        // For disconnection, get the client info from the hash table
        ClientUsernameEntry *entry = getClientEntry(ci->id);
        if (entry != NULL) {
            // Make a copy of the username before we remove it from the hash
            if (entry->username != NULL) {
                temp_username = ValkeyModule_Strdup(entry->username);
                if (temp_username != NULL) {
                    username = temp_username;
                } else {
                    ValkeyModule_Log(ctx, "warning", "Failed to allocate memory for username during disconnection");
                    username = "memory-error";
                }
            }
        } else {
            username = "unknown"; // Fallback if not found in hash
        }

        // Client disconnected - remove from hash table
        removeClientInfo(ci->id);
    }

    // Only log connection events if enabled and connections are in the event mask
    if (log_connection) {
        snprintf(buffer, sizeof(buffer), "type=%s", getClientTypeStr(ci));
        logAuditEvent("CONNECTION", event_type, buffer, (unsigned long long)ci->id, username, ci->addr, ci->port, EVENT_SUCCESS);
    }

    // Clean up our temporary memory
    if (temp_username != NULL) {
        ValkeyModule_Free(temp_username);
    }
}

int authLoggerCallback(ValkeyModuleCtx *ctx, ValkeyModuleString *username,
                       ValkeyModuleString *password, ValkeyModuleString **err) {

    VALKEYMODULE_NOT_USED(password);
    VALKEYMODULE_NOT_USED(err);

    if (config.enabled != 1 || !config.protocol_ready) return VALKEYMODULE_AUTH_NOT_HANDLED;

    // Extract username
    size_t username_len;
    const char *username_str = ValkeyModule_StringPtrLen(username, &username_len);

    // Get client information
    uint64_t client_id = ValkeyModule_GetClientId(ctx);
    char client_info[256] = "unknown";
    char client_ip[128] = "unknown";
    int client_port = 0;

    ValkeyModuleClientInfo client = VALKEYMODULE_CLIENTINFO_INITIALIZER_V1;
    if (ValkeyModule_GetClientInfoById(&client, client_id) == VALKEYMODULE_OK) {
        snprintf(client_info, sizeof(client_info), "%s:%d", client.addr, client.port);
        snprintf(client_ip, sizeof(client_ip), "%s", client.addr);
        client_port = client.port;
    }

    // Log the auth attempt
    logAuditEvent("AUTH", "AUTH", "password=<REDACTED>", (unsigned long long)client_id, username_str, client_ip, client_port, EVENT_ATTEMPT);

    // Store client info so the auth result callback can look it up
    int no_audit = isClientExcluded(username_str, client_ip);
    storeClientInfo(client_id, username_str, client_ip, client_port, no_audit);

    // We're just logging, not making auth decisions
    return VALKEYMODULE_AUTH_NOT_HANDLED;
}

void authenticationAttemptCallback(ValkeyModuleCtx *ctx, ValkeyModuleEvent eid,
                                    uint64_t subevent, void *data) {
    VALKEYMODULE_NOT_USED(ctx);
    VALKEYMODULE_NOT_USED(eid);
    VALKEYMODULE_NOT_USED(subevent);

    if (config.enabled != 1 || !config.protocol_ready) return;

    ValkeyModuleAuthenticationInfo *info = (ValkeyModuleAuthenticationInfo *)data;
    if (info->version != VALKEYMODULE_AUTHENTICATION_INFO_VERSION) return;

    // Look up stored client info for IP and port
    ClientUsernameEntry *entry = getClientEntry(info->client_id);
    if (entry && entry->no_audit) return;

    const char *ip_address = entry ? entry->ip_address : "unknown";
    int client_port = entry ? entry->client_port : 0;
    const char *username = info->username ? info->username : "unknown";

    int flag;

    if (info->result == VALKEYMODULE_AUTH_RESULT_GRANTED) {
        flag = EVENT_SUCCESS;
    } else {
        flag = EVENT_FAILURE;
        /* Persist the attempted username into the global client table so that
         * subsequent log entries for this connection reflect the name used in
         * this failed AUTH, not a stale value from before the attempt. */
        if (entry && info->username) {
            if (entry->username) ValkeyModule_Free(entry->username);
            entry->username = ValkeyModule_Strdup(info->username);
        }
    }

    logAuditEvent("AUTH", "AUTH", "", (unsigned long long)info->client_id, username, ip_address, client_port, flag);
}

void commandResultCallback(ValkeyModuleCtx *ctx, ValkeyModuleEvent eid,
                            uint64_t subevent, void *data) {
    VALKEYMODULE_NOT_USED(ctx);

    if (config.enabled != 1 || !config.protocol_ready) return;

    // Determine event type
    int is_acl_rejected = (eid.id == VALKEYMODULE_EVENT_COMMAND_RESULT_ACL_REJECTED);
    int is_rejected = (eid.id == VALKEYMODULE_EVENT_COMMAND_RESULT_REJECTED);
    int is_failure = (eid.id == VALKEYMODULE_EVENT_COMMAND_RESULT_FAILURE);

    // In failures-only mode, skip success events early (fast path)
    if (!is_failure && !is_rejected && !is_acl_rejected && config.command_result_mode == RESULT_MODE_FAILURES) return;

    ValkeyModuleCommandResultInfo *info = (ValkeyModuleCommandResultInfo *)data;

    // Verify ABI version
    if (info->version != VALKEYMODULE_COMMANDRESULTINFO_VERSION) return;

    // Get command name - use canonical command_name (e.g. "CLIENT|LIST") if available,
    // fall back to argv[0] for older server builds that don't populate it
    const char *cmd_str;
    size_t cmd_len;
    if (info->command_name != NULL) {
        cmd_str = info->command_name;
        cmd_len = strlen(cmd_str);
    } else {
        if (info->argc < 1 || info->argv == NULL || info->argv[0] == NULL) return;
        cmd_str = ValkeyModule_StringPtrLen(info->argv[0], &cmd_len);
    }

    // Get client info
    unsigned long long client = info->client_id;
    ClientUsernameEntry *entry = getClientEntry(client);

    // Init variables with defaults
    char *username = "unknown";
    char *ip_address = "unknown";
    int client_port = 0;
    int client_no_audit = 0;

    if (entry != NULL) {
        username = entry->username;
        ip_address = entry->ip_address;
        client_no_audit = entry->no_audit;
        client_port = entry->client_port;
    }
    else {
        if (config.ignore_internal_clients) {
            // Internal client - skip audit
            audit_metrics_inc_exclusion();
            return;
        }
    }

    // Get command info and category
    uint32_t effective_category = 0;
    const char *category_str = "OTHER";
    AuditModuleCommandInfo *cmd_info = ValkeyModule_GetCommandInfo(cmd_str, cmd_len);
    audit_filter_stats.user_command_lookups++;

    // Get prefix filters and resolve category BEFORE client exclusion check
    uint32_t prefix_category = 0;
    int prefix_result = checkPrefixFilters(cmd_str, cmd_len, &prefix_category);

    if (cmd_info != NULL) {
        effective_category = cmd_info->custom_category;

        if (effective_category != 0 && effective_category >= CATEGORY_USER_DEFINED_START) {
            audit_filter_stats.custom_category_matches++;
        }
        // if no custom category fall back to built-in
        if (effective_category == 0) {
            effective_category = getBuiltinCategoryForCommand(cmd_str, cmd_len);
            // Or use prefix_category if available
            if (effective_category == 0 && prefix_category != 0) {
                effective_category = prefix_category;
            }
            // Final fallback
            if (effective_category == 0) {
                effective_category = EVENT_OTHER;
            }
        }
    }

    // Fast check for audit module commands to avoid recursion
    if (cmd_len >= 5) {
        unsigned char c = cmd_str[0] | 0x20;
        if (c == 'a' &&
            ((cmd_str[1] | 0x20) == 'u') &
            ((cmd_str[2] | 0x20) == 'd') &
            ((cmd_str[3] | 0x20) == 'i') &
            ((cmd_str[4] | 0x20) == 't')) {
            return; // Skip audit
        }
    }

    // Resolve effective category if cmd_info lookup failed
    if (cmd_info == NULL) {
        if (prefix_category != 0) {
            effective_category = prefix_category;
        } else {
            // For subcommands in "parent|sub" canonical form (e.g. "config|get"),
            // fall back to the parent command's built-in category.
            const char *pipe = memchr(cmd_str, '|', cmd_len);
            if (pipe != NULL) {
                effective_category = getBuiltinCategoryForCommand(cmd_str, (size_t)(pipe - cmd_str));
            }
            if (effective_category == 0) {
                effective_category = EVENT_OTHER;
            }
        }
    }

    // Early exit if client is excluded
    if (client_no_audit) {
        if (effective_category != EVENT_CONFIG) {
            audit_metrics_inc_exclusion();
            return;
        }
        if (!config.always_audit_config) {
            audit_metrics_inc_exclusion();
            return;
        }
    }

    // Set flag to force audit for config commands if configured
    int force_audit_config = (effective_category == EVENT_CONFIG && config.always_audit_config);

    if (!force_audit_config) {
        if (prefix_result == FILTER_EXCLUDE) {
            audit_metrics_inc_exclusion();
            return;
        }
        if (cmd_info != NULL) {
            if (cmd_info->filter_action == FILTER_EXCLUDE) {
                audit_metrics_inc_exclusion();
                return;
            }
        }
        if (!(config.event_mask & effective_category)) {
            audit_metrics_inc_exclusion();
            return;
        }
    }

    // Get category name for logging
    category_str = getCategoryName(effective_category);

    char command_args[2048];
    char *args_ptr = command_args;
    size_t args_remaining = sizeof(command_args) - 1;
    *args_ptr = '\0';

    char error_buf[512];
    char *error_ptr = error_buf;
    size_t error_remaining = sizeof(error_buf) - 1;
    *error_ptr = '\0';

    #define APPEND_TO_ARGS(fmt, ...) do { \
        int written = snprintf(args_ptr, args_remaining, fmt, __VA_ARGS__); \
        if (written > 0 && (size_t)written < args_remaining) { \
            args_ptr += written; \
            args_remaining -= written; \
        } else { \
            args_remaining = 0; \
        } \
    } while(0)

    #define APPEND_ARG_LITERAL(str) do { \
        size_t len = strlen(str); \
        if (len < args_remaining) { \
            memcpy(args_ptr, str, len); \
            args_ptr += len; \
            args_remaining -= len; \
            *args_ptr = '\0'; \
        } else { \
            args_remaining = 0; \
        } \
    } while(0)

    #define APPEND_TO_ERROR(fmt, ...) do { \
        int written = snprintf(error_ptr, error_remaining, fmt, __VA_ARGS__); \
        if (written > 0 && (size_t)written < error_remaining) { \
            error_ptr += written; \
            error_remaining -= written; \
        } else { \
            error_remaining = 0; \
        } \
    } while(0)

    // Build command-specific args (no client_id/username/ip — those are top-level fields)
    if (effective_category == EVENT_CONFIG && args_remaining > 0) {
        if (info->argc > 1 && info->argv[1] != NULL) {
            size_t subcmd_len;
            const char *subcmd_str = ValkeyModule_StringPtrLen(info->argv[1], &subcmd_len);

            APPEND_TO_ARGS("subcommand=%s", subcmd_str);

            if (args_remaining > 0 && subcmd_len == 3 &&
                (strncasecmp(subcmd_str, "get", 3) == 0 || strncasecmp(subcmd_str, "set", 3) == 0)) {
                if (info->argc > 2 && info->argv[2] != NULL) {
                    size_t param_len;
                    const char *param_str = ValkeyModule_StringPtrLen(info->argv[2], &param_len);
                    APPEND_TO_ARGS(" param=%s", param_str);
                }
            }
        }
    }
    else if (effective_category == EVENT_AUTH && args_remaining > 0) {
        APPEND_ARG_LITERAL("password=<REDACTED>");
    }
    else if (effective_category == EVENT_KEYS && cmd_info && args_remaining > 0) {
        if (cmd_info->firstkey > 0 && cmd_info->firstkey < info->argc && info->argv[cmd_info->firstkey] != NULL) {
            size_t key_len;
            const char *key_str = ValkeyModule_StringPtrLen(info->argv[cmd_info->firstkey], &key_len);
            APPEND_TO_ARGS("key=%s", key_str);
        }

        if (!config.disable_payload && args_remaining > 0 && cmd_info->firstkey > 0) {
            int payload_idx = cmd_info->firstkey + 1;
            if (payload_idx < info->argc && info->argv[payload_idx] != NULL) {
                size_t payload_len;
                const char *payload_str = ValkeyModule_StringPtrLen(info->argv[payload_idx], &payload_len);

                size_t max_payload = config.max_payload_size;
                if (payload_len > max_payload) {
                    payload_len = max_payload;
                }

                if (payload_len > 0) {
                    APPEND_TO_ARGS(" payload=%.*s", (int)payload_len, payload_str);
                    if (payload_len == max_payload && args_remaining > 0) {
                        APPEND_ARG_LITERAL("...(truncated)");
                    }
                }
            }
        }
    }
    else if (args_remaining > 0) {
        int max_args_to_log = 3;
        int first_arg = 1;

        for (int i = 1; i < info->argc && i <= max_args_to_log && args_remaining > 0; i++) {
            if (info->argv[i] != NULL) {
                size_t arg_len;
                const char *arg_str = ValkeyModule_StringPtrLen(info->argv[i], &arg_len);

                size_t max_arg_len = 50;
                const char *sep = first_arg ? "" : " ";
                first_arg = 0;
                if (arg_len > max_arg_len) {
                    APPEND_TO_ARGS("%sarg%d=%.50s...", sep, i, arg_str);
                } else {
                    APPEND_TO_ARGS("%sarg%d=%.*s", sep, i, (int)arg_len, arg_str);
                }
            }
        }

        if (info->argc > max_args_to_log + 1 && args_remaining > 0) {
            APPEND_TO_ARGS(" (and %d more args)", info->argc - max_args_to_log - 1);
        }
    }

    #undef APPEND_TO_ARGS
    #undef APPEND_ARG_LITERAL
    #undef APPEND_TO_ERROR

    command_args[sizeof(command_args) - 1] = '\0';

    int flag;
    if (is_acl_rejected) {
        flag = EVENT_FAILURE;
        // subevent reuses ValkeyModuleACLLogEntryReason values (0=AUTH,1=CMD,2=KEY,3=CHANNEL,4=DB)
        const char *reason_str = "unknown";
        switch ((int)subevent) {
            case VALKEYMODULE_ACL_LOG_AUTH:    reason_str = "auth"; break;
            case VALKEYMODULE_ACL_LOG_CMD:     reason_str = "command"; break;
            case VALKEYMODULE_ACL_LOG_KEY:     reason_str = "key"; break;
            case VALKEYMODULE_ACL_LOG_CHANNEL: reason_str = "channel"; break;
            case VALKEYMODULE_ACL_LOG_DB:      reason_str = "db"; break;
        }
        if (error_remaining > 0) {
            int written = snprintf(error_ptr, error_remaining, "acl_deny_reason=%s", reason_str);
            if (written > 0 && (size_t)written < error_remaining) {
                error_ptr += written;
                error_remaining -= written;
            }
        }
        // rejection_context carries key/channel name for ACL_LOG_KEY and ACL_LOG_CHANNEL
        if (info->rejection_context != NULL && error_remaining > 0) {
            snprintf(error_ptr, error_remaining, " acl_object=%s", info->rejection_context);
        }
        error_buf[sizeof(error_buf) - 1] = '\0';
        // Override category to AUTH for ACL rejected events
        category_str = getCategoryName(EVENT_AUTH);
    } else if (is_rejected) {
        flag = EVENT_FAILURE;
        // rejection_context is the full error reply string sent to the client
        if (info->rejection_context != NULL && error_remaining > 0) {
            snprintf(error_ptr, error_remaining, "rejected=%s", info->rejection_context);
        }
        error_buf[sizeof(error_buf) - 1] = '\0';
    } else {
        flag = is_failure ? EVENT_FAILURE : EVENT_SUCCESS;
    }
    logAuditEventFull(category_str, cmd_str, command_args, client, username, ip_address, client_port, flag, info->duration_us, info->dirty, error_buf);
}

// to be removed
// Command handler for the AUDITUSERS command
int AuditUsersCommand(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    VALKEYMODULE_NOT_USED(argv);
    VALKEYMODULE_NOT_USED(argc);
    
    printUserHashContents(ctx);
    
    // Reply to client
    ValkeyModule_ReplyWithSimpleString(ctx, "OK - user hash table dumped to logs");
    
    return VALKEYMODULE_OK;
}

/////  Module init and shutdown  /////
static int initAuditModule(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    // Set default file path
    config.file_path = ValkeyModule_Strdup("/var/log/valkey/audit.log");
    
    // Initialize TCP defaults
    config.tcp_host = ValkeyModule_Strdup("127.0.0.1");  // Default to localhost
    config.tcp_port = 514;                  // Default to traditional syslog port
    config.tcp_timeout_ms = 5000;           // 5 seconds connect timeout
    config.tcp_retry_interval_ms = 1000;    // 1 second between retries
    config.tcp_max_retries = 3;             // Retry 3 times by default
    config.tcp_reconnect_on_failure = 1;    // Enable automatic reconnection
    config.tcp_buffer_on_disconnect = 1;    // Buffer logs during disconnection

    // Process module arguments if any
    for (int i = 0; i < argc; i++) {
        size_t arglen;
        const char *arg = ValkeyModule_StringPtrLen(argv[i], &arglen);
        
        // Handle enable argument
        if (i < argc-1 && strcasecmp(arg, "enabled") == 0) {
            const char *enabled = ValkeyModule_StringPtrLen(argv[i+1], NULL);
            i++;
        
            if (strcasecmp(enabled, "yes") == 0 || strcasecmp(enabled, "1") == 0) {
                config.enabled = 1;
            } else if (strcasecmp(enabled, "no") == 0 || strcasecmp(enabled, "0") == 0) {
                config.enabled = 0;
            } else {
                ValkeyModule_Log(ctx, "warning", "Unknown value for enable '%s', using default", enabled);
            }
        }
        // Handle always_audit_config argument 
        else if (i < argc-1 && strcasecmp(arg, "always_audit_config") == 0) {
            const char *always_audit_config = ValkeyModule_StringPtrLen(argv[i+1], NULL);
            i++;
        
            if (strcasecmp(always_audit_config, "yes") == 0 || strcasecmp(always_audit_config, "1") == 0) {
                config.always_audit_config = 1;
            } else if (strcasecmp(always_audit_config, "no") == 0 || strcasecmp(always_audit_config, "0") == 0){
                config.always_audit_config = 0;
            } else {
                ValkeyModule_Log(ctx, "warning", "Unknown value for always_audit_config '%s', using default", always_audit_config);
            }
        }
        // Handle protocol argument
        else if (i < argc-1 && strcasecmp(arg, "protocol") == 0) {
            const char *protocol = ValkeyModule_StringPtrLen(argv[i+1], NULL);
            i++;  // Skip the protocol argument since we processed it
            
            if (strcasecmp(protocol, "file") == 0) {
                config.protocol = AUDIT_PROTOCOL_FILE;
                
                // Check if there's another argument available for filepath
                if (i < argc-1) {
                    config.file_path = ValkeyModule_Strdup(ValkeyModule_StringPtrLen(argv[i+1], NULL));
                    i++;  // Skip the filepath argument
                } else {
                    ValkeyModule_Log(ctx, "warning", "Missing filepath for file protocol, using default");
                }
            } else if (strcasecmp(protocol, "syslog") == 0) {
                config.protocol = AUDIT_PROTOCOL_SYSLOG;
                
                // Check if there's another argument available for syslog-facility
                if (i < argc-1) {
                    const char *facility = ValkeyModule_StringPtrLen(argv[i+1], NULL);
                    if (strcasecmp(facility, "local0") == 0) config.syslog_facility = LOG_LOCAL0;
                    else if (strcasecmp(facility, "local1") == 0) config.syslog_facility = LOG_LOCAL1;
                    else if (strcasecmp(facility, "local2") == 0) config.syslog_facility = LOG_LOCAL2;
                    else if (strcasecmp(facility, "local3") == 0) config.syslog_facility = LOG_LOCAL3;
                    else if (strcasecmp(facility, "local4") == 0) config.syslog_facility = LOG_LOCAL4;
                    else if (strcasecmp(facility, "local5") == 0) config.syslog_facility = LOG_LOCAL5;
                    else if (strcasecmp(facility, "local6") == 0) config.syslog_facility = LOG_LOCAL6;
                    else if (strcasecmp(facility, "local7") == 0) config.syslog_facility = LOG_LOCAL7;
                    else if (strcasecmp(facility, "user") == 0) config.syslog_facility = LOG_USER;
                    else if (strcasecmp(facility, "daemon") == 0) config.syslog_facility = LOG_DAEMON;
                    else {
                        ValkeyModule_Log(ctx, "warning", "Unknown syslog facility '%s', using default", facility);
                    }
                    i++;
                } else {
                    ValkeyModule_Log(ctx, "warning", "Missing syslog-facility for syslog protocol, using default");
                }
            } else if (strcasecmp(protocol, "tcp") == 0) {
                config.protocol = AUDIT_PROTOCOL_TCP;
                
                // Check if there's another argument available for tcp host:port
                if (i < argc-1) {
                    const char *hostport = ValkeyModule_StringPtrLen(argv[i+1], NULL);
                    i++;  // Skip the host:port argument
                    
                    // Parse host:port format
                    const char *colon = strchr(hostport, ':');
                    if (colon) {
                        // Split host and port
                        size_t host_len = colon - hostport;
                        config.tcp_host = ValkeyModule_Calloc(1, host_len + 1);
                        snprintf(config.tcp_host, host_len + 1, "%s", hostport);
                        
                        // Parse port
                        char *endptr;
                        long port = strtol(colon + 1, &endptr, 10);
                        if (*endptr != '\0' || port <= 0 || port > 65535) {
                            ValkeyModule_Log(ctx, "warning", 
                                "Invalid TCP port '%s', using default port %d", 
                                colon + 1, config.tcp_port);
                        } else {
                            config.tcp_port = (int)port;
                        }
                    } else {
                        // Just a hostname without port
                        config.tcp_host = ValkeyModule_Strdup(hostport);
                    }
                } else {
                    ValkeyModule_Log(ctx, "warning", 
                        "Missing host:port for TCP protocol, using default %s:%d",
                        config.tcp_host, config.tcp_port);
                }
            } else {
                ValkeyModule_Log(ctx, "warning", "Unknown protocol '%s', using default", protocol);
            }
        }
        // Handle format argument
        else if (i < argc-1 && strcasecmp(arg, "format") == 0) {
            const char *format = ValkeyModule_StringPtrLen(argv[i+1], NULL);
            i++;  // Skip the next argument since we processed it
            
            if (strcasecmp(format, "text") == 0) {
                config.format = FORMAT_TEXT;
            } else if (strcasecmp(format, "json") == 0) {
                config.format = FORMAT_JSON;
            } else if (strcasecmp(format, "csv") == 0) {
                config.format = FORMAT_CSV;
            } else {
                ValkeyModule_Log(ctx, "warning", "Unknown format '%s', using default", format);
            }
        }
        // Handle events argument
        else if (i < argc-1 && strcasecmp(arg, "events") == 0) {
            const char *events = ValkeyModule_StringPtrLen(argv[i+1], NULL);
            i++;

            // Parse comma-separated event list
            config.event_mask = 0;  // Reset events
            
            char *events_copy = ValkeyModule_Strdup(events);
            char *token = strtok(events_copy, ",");
            
            while (token != NULL) {
                if (strcasecmp(token, "connections") == 0) {
                    config.event_mask |= EVENT_CONNECTIONS;
                } else if (strcasecmp(token, "auth") == 0) {
                    config.event_mask |= EVENT_AUTH;
                } else if (strcasecmp(token, "config") == 0) {
                    config.event_mask |= EVENT_CONFIG;
                } else if (strcasecmp(token, "keys") == 0) {
                    config.event_mask |= EVENT_KEYS;
                } else if (strcasecmp(token, "other") == 0) {
                    config.event_mask |= EVENT_OTHER;
                } else if (strcasecmp(token, "all") == 0) {
                    config.event_mask = EVENT_CONNECTIONS | EVENT_AUTH | EVENT_CONFIG | EVENT_KEYS | EVENT_OTHER;
                } else if (strcasecmp(token, "none") == 0) {
                    config.event_mask = 0;
                } else {
                    ValkeyModule_Log(ctx, "warning", "Unknown event type '%s', ignoring", token);
                }
                
                token = strtok(NULL, ",");
            }
            
            ValkeyModule_Free(events_copy);
        }
        // Handle excluderules argument
        else if (i < argc-1 && strcasecmp(arg, "excluderules") == 0) {
            const char *exclude_rules = ValkeyModule_StringPtrLen(argv[i+1], NULL);
            i++;  // Skip the next argument since we processed it
            
            // Update the exclusion rules
            updateExclusionRules(exclude_rules);
        }
        // Handle disable-payload argument
        else if (strcasecmp(arg, "payload_disable") == 0) {
            config.disable_payload = 1;
        }
        // Handle max-payload-size argument
        else if (i < argc-1 && strcasecmp(arg, "payload_maxsize") == 0) {
            const char *size_str = ValkeyModule_StringPtrLen(argv[i+1], NULL);
            i++;  // Skip the next argument since we processed it
            
            char *endptr;
            long size = strtol(size_str, &endptr, 10);
            
            if (*endptr != '\0' || size < 0) {
                ValkeyModule_Log(ctx, "warning", "Invalid payload size '%s', using default", size_str);
            } else {
                config.max_payload_size = (size_t)size;
            }
        }
        // TCP-specific configuration options
        else if (i < argc-1 && strcasecmp(arg, "tcp_timeout") == 0) {
            const char *timeout_str = ValkeyModule_StringPtrLen(argv[i+1], NULL);
            i++;
            
            char *endptr;
            long timeout = strtol(timeout_str, &endptr, 10);
            
            if (*endptr != '\0' || timeout <= 0) {
                ValkeyModule_Log(ctx, "warning", "Invalid TCP timeout '%s', using default", timeout_str);
            } else {
                config.tcp_timeout_ms = (int)timeout;
            }
        }
        else if (i < argc-1 && strcasecmp(arg, "tcp_retry_interval") == 0) {
            const char *interval_str = ValkeyModule_StringPtrLen(argv[i+1], NULL);
            i++;
            
            char *endptr;
            long interval = strtol(interval_str, &endptr, 10);
            
            if (*endptr != '\0' || interval < 0) {
                ValkeyModule_Log(ctx, "warning", "Invalid TCP retry interval '%s', using default", interval_str);
            } else {
                config.tcp_retry_interval_ms = (int)interval;
            }
        }
        else if (i < argc-1 && strcasecmp(arg, "tcp_max_retries") == 0) {
            const char *retries_str = ValkeyModule_StringPtrLen(argv[i+1], NULL);
            i++;
            
            char *endptr;
            long retries = strtol(retries_str, &endptr, 10);
            
            if (*endptr != '\0' || retries < 0) {
                ValkeyModule_Log(ctx, "warning", "Invalid TCP max retries '%s', using default", retries_str);
            } else {
                config.tcp_max_retries = (int)retries;
            }
        }
        else if (i < argc-1 && strcasecmp(arg, "tcp_reconnect") == 0) {
            const char *reconnect = ValkeyModule_StringPtrLen(argv[i+1], NULL);
            i++;
            
            if (strcasecmp(reconnect, "yes") == 0 || strcasecmp(reconnect, "1") == 0) {
                config.tcp_reconnect_on_failure = 1;
            } else if (strcasecmp(reconnect, "no") == 0 || strcasecmp(reconnect, "0") == 0) {
                config.tcp_reconnect_on_failure = 0;
            } else {
                ValkeyModule_Log(ctx, "warning", "Unknown value for tcp_reconnect '%s', using default", reconnect);
            }
        }
        else if (i < argc-1 && strcasecmp(arg, "tcp_buffer") == 0) {
            const char *buffer = ValkeyModule_StringPtrLen(argv[i+1], NULL);
            i++;

            if (strcasecmp(buffer, "yes") == 0 || strcasecmp(buffer, "1") == 0) {
                config.tcp_buffer_on_disconnect = 1;
            } else if (strcasecmp(buffer, "no") == 0 || strcasecmp(buffer, "0") == 0) {
                config.tcp_buffer_on_disconnect = 0;
            } else {
                ValkeyModule_Log(ctx, "warning", "Unknown value for tcp_buffer '%s', using default", buffer);
            }
        }
        // Handle ignore_internal_clients argument
        else if (i < argc-1 && strcasecmp(arg, "ignore_internal_clients") == 0) {
            const char *ignore_internal = ValkeyModule_StringPtrLen(argv[i+1], NULL);
            i++;

            if (strcasecmp(ignore_internal, "yes") == 0 || strcasecmp(ignore_internal, "1") == 0) {
                config.ignore_internal_clients = 1;
            } else if (strcasecmp(ignore_internal, "no") == 0 || strcasecmp(ignore_internal, "0") == 0) {
                config.ignore_internal_clients = 0;
            } else {
                ValkeyModule_Log(ctx, "warning", "Unknown value for ignore_internal_clients '%s', using default", ignore_internal);
            }
        }
        // Handle command_result_mode argument
        else if (i < argc-1 && strcasecmp(arg, "command_result_mode") == 0) {
            const char *mode = ValkeyModule_StringPtrLen(argv[i+1], NULL);
            i++;

            if (strcasecmp(mode, "all") == 0) {
                config.command_result_mode = RESULT_MODE_ALL;
            } else if (strcasecmp(mode, "failures") == 0) {
                config.command_result_mode = RESULT_MODE_FAILURES;
            } else {
                ValkeyModule_Log(ctx, "warning", "Unknown value for command_result_mode '%s', using default 'failures'", mode);
            }
        }
    }

    return VALKEYMODULE_OK;
}

// Register the commands, connection callback and command filter functions
int ValkeyModule_OnLoad(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    if (ValkeyModule_Init(ctx,"audit",VALKEYAUDIT_MODULE_VERSION,VALKEYMODULE_APIVER_1) == VALKEYMODULE_ERR)
        return VALKEYMODULE_ERR;

    ValkeyModule_SetModuleOptions(ctx, VALKEYMODULE_OPTIONS_HANDLE_ATOMIC_SLOT_MIGRATION);

    char buffer[128];
    snprintf(buffer, sizeof(buffer), 
                "valkey-audit version: %s",
                VALKEYAUDIT_MODULE_VERSION_STR);
    ValkeyModule_Log(ctx, "notice", "%s", buffer);

    // Init server_hostname variable
    if (gethostname(server_hostname, sizeof(server_hostname)) != 0) {
        ValkeyModule_Log(ctx, "notice", "Audit error getting hostname: %s\n", strerror(errno));
    }

    // Get the server loglevel
    ValkeyModuleCallReply *reply = ValkeyModule_Call(ctx, "CONFIG", "cc", "GET", "loglevel");
    if (reply != NULL && ValkeyModule_CallReplyType(reply) == VALKEYMODULE_REPLY_ARRAY) {
        size_t len = ValkeyModule_CallReplyLength(reply);
        if (len >= 2) {
            ValkeyModuleCallReply *value_reply = ValkeyModule_CallReplyArrayElement(reply, 1); // Fixed typo
            if (ValkeyModule_CallReplyType(value_reply) == VALKEYMODULE_REPLY_STRING) {
                size_t str_len;
                const char *log_level_str = ValkeyModule_CallReplyStringPtr(value_reply, &str_len);
                if (strncmp(log_level_str, "debug", str_len) == 0) {
                    loglevel_debug = 1;
                } else {
                    loglevel_debug = 0;
                }
            }
        }
    }
    ValkeyModule_FreeCallReply(reply);

    // Initialize metrics
    audit_metrics_init();
    if (audit_metrics_register_info(ctx) == VALKEYMODULE_ERR)
        return VALKEYMODULE_ERR;  

    // The audit logging system (buffer + writer thread) is initialized after
    // ValkeyModule_LoadConfigs, so audit.buffer_size from the config file applies.

    // Initialize new filter systems
    initPrefixFilters();
    initCustomCategories();

    // Initialize the audit module config with passed arguments
    if (initAuditModule(ctx, argv, argc) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // Open audit file if protocol is FILE and it hasn't been opened yet
    if (config.protocol == AUDIT_PROTOCOL_FILE && config.file_fd == -1) {
        config.file_fd = open(config.file_path, O_WRONLY | O_APPEND | O_CREAT, 0644);
        if (config.file_fd == -1) {
            ValkeyModule_Log(ctx, "warning",
                           "Failed to open audit log file '%s': %s",
                           config.file_path, strerror(errno));
            ValkeyModule_Log(ctx, "warning",
                           "Check that the directory exists and has correct permissions");
            ValkeyModule_Log(ctx, "warning",
                           "Audit logging will be disabled until a valid protocol is configured");
            config.protocol_ready = 0;
            audit_metrics_set_status(AUDIT_PROTOCOL_FILE, AUDIT_STATUS_ERROR);
        } else {
            config.protocol_ready = 1;
            audit_metrics_set_status(AUDIT_PROTOCOL_FILE, AUDIT_STATUS_CONNECTED);
            ValkeyModule_Log(ctx, "notice", "Audit log file opened successfully: %s", config.file_path);
        }
    }

    // Initialize hash table for client usernames
    for (int i = 0; i < USERNAME_HASH_SIZE; i++) {
        username_hash[i] = NULL;
    }

    // Register module configurations
    char default_protocol[256];
    if (config.protocol == AUDIT_PROTOCOL_FILE) {
        snprintf(default_protocol, sizeof(default_protocol), "file %s", config.file_path);
    }
    else if (config.protocol == AUDIT_PROTOCOL_SYSLOG) {       
        char facility[12];
        if (config.syslog_facility == LOG_LOCAL0) snprintf(facility, sizeof(facility), "local0");
        else if (config.syslog_facility == LOG_LOCAL1) snprintf(facility, sizeof(facility), "local1");
        else if (config.syslog_facility == LOG_LOCAL2) snprintf(facility, sizeof(facility), "local2");
        else if (config.syslog_facility == LOG_LOCAL3) snprintf(facility, sizeof(facility), "local3");
        else if (config.syslog_facility == LOG_LOCAL4) snprintf(facility, sizeof(facility), "local4");
        else if (config.syslog_facility == LOG_LOCAL5) snprintf(facility, sizeof(facility), "local5");
        else if (config.syslog_facility == LOG_LOCAL6) snprintf(facility, sizeof(facility), "local6");
        else if (config.syslog_facility == LOG_LOCAL7) snprintf(facility, sizeof(facility), "local7");
        else if (config.syslog_facility == LOG_USER) snprintf(facility, sizeof(facility), "user");
        else if (config.syslog_facility == LOG_DAEMON) snprintf(facility, sizeof(facility), "daemon");
        else {
            ValkeyModule_Log(ctx, "warning", "Unknown syslog facility '%s', using default", facility);
        }
        snprintf(default_protocol, sizeof(default_protocol), "syslog %s", facility);
    }
    else if (config.protocol == AUDIT_PROTOCOL_TCP) {       
        snprintf(default_protocol, sizeof(default_protocol), "tcp %s:%d", config.tcp_host, config.tcp_port );
    }
    else {
        // default to 
        snprintf(default_protocol, sizeof(default_protocol), "file %s", config.file_path);
    }

    if (ValkeyModule_RegisterStringConfig(ctx, "protocol", default_protocol, 
        VALKEYMODULE_CONFIG_DEFAULT,
        getAuditProtocol, setAuditProtocol, 
        NULL, NULL) == VALKEYMODULE_ERR) {
    return VALKEYMODULE_ERR;
}

    const char* format_strings[] = {
        "text",   // FORMAT_TEXT (0)
        "json",   // FORMAT_JSON (1)
        "csv",    // FORMAT_CSV (2)
    };
    const char* default_format = format_strings[config.format];

    if (ValkeyModule_RegisterStringConfig(ctx, "format", default_format, 
            VALKEYMODULE_CONFIG_DEFAULT,
            getAuditFormat, setAuditFormat, 
            NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // Create a string representation of the default event mask
    char default_events[256] = "";
    int pos = 0;
    
    if (config.event_mask & EVENT_CONNECTIONS) {
        pos += snprintf(default_events + pos, sizeof(default_events) - pos, "connections,");
    }
    if (config.event_mask & EVENT_AUTH) {
        pos += snprintf(default_events + pos, sizeof(default_events) - pos, "auth,");
    }
    if (config.event_mask & EVENT_CONFIG) {
        pos += snprintf(default_events + pos, sizeof(default_events) - pos, "config,");
    }
    if (config.event_mask & EVENT_KEYS) {
        pos += snprintf(default_events + pos, sizeof(default_events) - pos, "keys,");
    }
    if (config.event_mask & EVENT_OTHER) {
        pos += snprintf(default_events + pos, sizeof(default_events) - pos, "other,");
    }
    
    // Remove trailing comma if any events were added
    if (pos > 0) {
        default_events[pos - 1] = '\0';
    }

    if (ValkeyModule_RegisterStringConfig(ctx, "events", default_events, 
            VALKEYMODULE_CONFIG_DEFAULT,
            getAuditEvents, setAuditEvents, 
            NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    if (ValkeyModule_RegisterBoolConfig(ctx, "payload_disable", config.disable_payload, 
            VALKEYMODULE_CONFIG_DEFAULT,
            getAuditPayloadDisable, setAuditPayloadDisable, 
            NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    if (ValkeyModule_RegisterNumericConfig(ctx, "write_batch_size", AUDIT_WRITE_BATCH_DEFAULT,
           VALKEYMODULE_CONFIG_DEFAULT | VALKEYMODULE_CONFIG_MEMORY,
           AUDIT_WRITE_BATCH_MIN, AUDIT_WRITE_BATCH_MAX,
           getAuditWriteBatchSize, setAuditWriteBatchSize,
           NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    static const char *buffer_full_names[] = {"drop", "block"};
    static const int buffer_full_values[] = {AUDIT_BUFFER_FULL_DROP, AUDIT_BUFFER_FULL_BLOCK};
    if (ValkeyModule_RegisterEnumConfig(ctx, "buffer_full_policy", AUDIT_BUFFER_FULL_DROP,
           VALKEYMODULE_CONFIG_DEFAULT,
           buffer_full_names, buffer_full_values, 2,
           getAuditBufferFullPolicy, setAuditBufferFullPolicy,
           NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    if (ValkeyModule_RegisterNumericConfig(ctx, "buffer_full_timeout_ms", AUDIT_BUFFER_FULL_TIMEOUT_DEFAULT,
           VALKEYMODULE_CONFIG_DEFAULT,
           AUDIT_BUFFER_FULL_TIMEOUT_MIN, AUDIT_BUFFER_FULL_TIMEOUT_MAX,
           getAuditBufferFullTimeoutMs, setAuditBufferFullTimeoutMs,
           NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    if (ValkeyModule_RegisterNumericConfig(ctx, "writer_linger_ms", AUDIT_WRITER_LINGER_DEFAULT,
           VALKEYMODULE_CONFIG_DEFAULT,
           AUDIT_WRITER_LINGER_MIN, AUDIT_WRITER_LINGER_MAX,
           getAuditWriterLingerMs, setAuditWriterLingerMs,
           NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    if (ValkeyModule_RegisterNumericConfig(ctx, "payload_maxsize", config.max_payload_size,
           VALKEYMODULE_CONFIG_DEFAULT,
           0,            // Minimum value
           LLONG_MAX,    // Maximum value
           getAuditPayloadMaxSize, setAuditPayloadMaxSize, 
           NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    ValkeyModuleString *initial_rules = getAuditExclusionRules("excluderules", NULL);
    const char *default_val = ValkeyModule_StringPtrLen(initial_rules, NULL);
    if (ValkeyModule_RegisterStringConfig(ctx, "excluderules", default_val, 
            VALKEYMODULE_CONFIG_DEFAULT,
            getAuditExclusionRules, setAuditExclusionRules, 
            NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    ValkeyModule_FreeString(ctx, initial_rules);

    if (ValkeyModule_RegisterBoolConfig(ctx, "enabled", config.enabled, 
            VALKEYMODULE_CONFIG_DEFAULT,
            getAuditEnabled, setAuditEnabled, 
            NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    if (ValkeyModule_RegisterBoolConfig(ctx, "always_audit_config", config.always_audit_config, 
            VALKEYMODULE_CONFIG_DEFAULT,
            getAuditAlwaysAuditConfig, setAuditAlwaysAuditConfig,
            NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    const char* default_tcp_host = config.tcp_host ? config.tcp_host : "";
    if (ValkeyModule_RegisterStringConfig(ctx, "tcp_host", default_tcp_host, 
            VALKEYMODULE_CONFIG_DEFAULT,
            getAuditTcpHost, setAuditTcpHost, 
            NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // Register TCP port configuration
    if (ValkeyModule_RegisterNumericConfig(ctx, "tcp_port", config.tcp_port,
           VALKEYMODULE_CONFIG_DEFAULT,
           1,            // Minimum port
           65535,        // Maximum port
           getAuditTcpPort, setAuditTcpPort, 
           NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // Register TCP timeout configuration
    if (ValkeyModule_RegisterNumericConfig(ctx, "tcp_timeout_ms", config.tcp_timeout_ms,
           VALKEYMODULE_CONFIG_DEFAULT,
           100,          // Minimum 100ms
           60000,        // Maximum 60 seconds
           getAuditTcpTimeout, setAuditTcpTimeout, 
           NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // Register TCP retry interval configuration
    if (ValkeyModule_RegisterNumericConfig(ctx, "tcp_retry_interval_ms", config.tcp_retry_interval_ms,
           VALKEYMODULE_CONFIG_DEFAULT,
           100,          // Minimum 100ms
           300000,       // Maximum 5 minutes
           getAuditTcpRetryInterval, setAuditTcpRetryInterval, 
           NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // Register TCP max retries configuration
    if (ValkeyModule_RegisterNumericConfig(ctx, "tcp_max_retries", config.tcp_max_retries,
           VALKEYMODULE_CONFIG_DEFAULT,
           0,            // No retries
           100,          // Maximum retries
           getAuditTcpMaxRetries, setAuditTcpMaxRetries, 
           NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // Register TCP reconnect on failure configuration
    if (ValkeyModule_RegisterBoolConfig(ctx, "tcp_reconnect_on_failure", config.tcp_reconnect_on_failure, 
            VALKEYMODULE_CONFIG_DEFAULT,
            getAuditTcpReconnectOnFailure, setAuditTcpReconnectOnFailure, 
            NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // Register TCP buffer on disconnect configuration
    if (ValkeyModule_RegisterBoolConfig(ctx, "tcp_buffer_on_disconnect", config.tcp_buffer_on_disconnect, 
            VALKEYMODULE_CONFIG_DEFAULT,
            getAuditTcpBufferOnDisconnect, setAuditTcpBufferOnDisconnect, 
            NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // Register ignore flag for internal clients
    if (ValkeyModule_RegisterBoolConfig(ctx, "ignore_internal_clients", config.ignore_internal_clients,
            VALKEYMODULE_CONFIG_DEFAULT,
            getIgnoreInternalClients, setIgnoreInternalClients,
            NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // Register command_result_mode config
    if (ValkeyModule_RegisterStringConfig(ctx, "command_result_mode", "failures",
            VALKEYMODULE_CONFIG_DEFAULT,
            getAuditCommandResultMode, setAuditCommandResultMode,
            NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // Register buffer size configuration. Startup-only: the buffer is allocated
    // once, after ValkeyModule_LoadConfigs below.
    if (ValkeyModule_RegisterNumericConfig(ctx, "buffer_size", AUDIT_BUFFER_SIZE_DEFAULT,
           VALKEYMODULE_CONFIG_IMMUTABLE | VALKEYMODULE_CONFIG_MEMORY,
           AUDIT_BUFFER_SIZE_MIN,
           AUDIT_BUFFER_SIZE_MAX,
           getAuditBufferSize, setAuditBufferSize,
           NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // audit.exclude_commands
    if (ValkeyModule_RegisterStringConfig(ctx, "exclude_commands", "", 
            VALKEYMODULE_CONFIG_DEFAULT,
            getAuditExcludeCommands, setAuditExcludeCommands, 
            NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    
    // audit.prefix_filter
    if (ValkeyModule_RegisterStringConfig(ctx, "prefix_filter", "", 
            VALKEYMODULE_CONFIG_DEFAULT,
            getAuditPrefixFilter, setAuditPrefixFilter, 
            NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    
    // audit.custom_category
    if (ValkeyModule_RegisterStringConfig(ctx, "custom_category", "", 
            VALKEYMODULE_CONFIG_DEFAULT,
            getAuditCustomCategory, setAuditCustomCategory, 
            NULL, NULL) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // Load all configurations
    if (ValkeyModule_LoadConfigs(ctx) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // Initialize audit logging system now that audit.buffer_size is final.
    // Nothing writes audit events before this: the event callbacks are
    // registered below.
    if (initAuditLog(&config) != 0) {
        ValkeyModule_Log(ctx, "warning", "Failed to initialize audit logging system");
        // Clean up any resources and potentially return error
        if (config.file_fd != -1) close(config.file_fd);
        return VALKEYMODULE_ERR;
    }
    ValkeyModule_Log(ctx, "notice",
                     "Audit logging system initialized successfully (buffer_size=%zu)",
                     config.buffer_size);
    
    // Register the AUDITUSERS command separately (keeping it as a top-level command)
    if (ValkeyModule_CreateCommand(ctx, "auditusers", 
            AuditUsersCommand,
            "admin", 0, 0, 0) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    // Subscribe to client connection/disconnection events
    if (ValkeyModule_SubscribeToServerEvent(ctx,
        ValkeyModuleEvent_ClientChange, clientChangeCallback) == VALKEYMODULE_ERR)
        return VALKEYMODULE_ERR;

    // Register the auth callback
    ValkeyModule_RegisterAuthCallback(ctx, authLoggerCallback);

    // Subscribe to authentication attempt events for success/failure outcomes
    if (ValkeyModule_SubscribeToServerEvent(ctx,
        ValkeyModuleEvent_AuthenticationAttempt, authenticationAttemptCallback) == VALKEYMODULE_ERR) {
        ValkeyModule_Log(ctx, "warning",
            "Authentication attempt events not supported by this server. "
            "Auth success/failure auditing may be limited.");
    } else {
        ValkeyModule_Log(ctx, "notice", "Subscribed to authentication attempt events");
    }

    // Subscribe to command result events (requires Valkey server with commandresult API)
    // Always subscribe to failure events by default.
    // Only subscribe to success events when command_result_mode=all to avoid
    // server-side overhead of preparing event data for every successful command.
    // Changing command_result_mode from failures to all requires the module reloaded to take full effect.
    if (ValkeyModule_SubscribeToServerEvent(ctx,
        ValkeyModuleEvent_CommandResultFailure, commandResultCallback) == VALKEYMODULE_ERR) {
        ValkeyModule_Log(ctx, "warning",
            "Command result failure events not supported by this server. "
            "Command result auditing disabled.");
    } else {
        ValkeyModule_Log(ctx, "notice", "Subscribed to command result failure events");
    }

    if (config.command_result_mode == RESULT_MODE_ALL) {
        if (ValkeyModule_SubscribeToServerEvent(ctx,
            ValkeyModuleEvent_CommandResultSuccess, commandResultCallback) == VALKEYMODULE_ERR) {
            ValkeyModule_Log(ctx, "warning",
                "Command result success events not supported by this server.");
        } else {
            ValkeyModule_Log(ctx, "notice", "Subscribed to command result success events");
        }
    } else {
        ValkeyModule_Log(ctx, "notice",
            "command_result_mode=failures: not subscribing to success events (zero overhead). "
            "Set command_result_mode=all and reload module to audit successful commands.");
    }

    // Subscribe to non-ACL rejected events (OOM, NOSCRIPT, NOMULTI, etc.)
    if (ValkeyModule_SubscribeToServerEvent(ctx,
        ValkeyModuleEvent_CommandResultRejected, commandResultCallback) == VALKEYMODULE_ERR) {
        ValkeyModule_Log(ctx, "warning",
            "Command result rejected events not supported by this server.");
    } else {
        ValkeyModule_Log(ctx, "notice", "Subscribed to command result rejected events");
    }

    // Subscribe to ACL rejected events (NOPERM rejections)
    if (ValkeyModule_SubscribeToServerEvent(ctx,
        ValkeyModuleEvent_CommandResultACLRejected, commandResultCallback) == VALKEYMODULE_ERR) {
        ValkeyModule_Log(ctx, "warning",
            "Command result ACL rejected events not supported by this server.");
    } else {
        ValkeyModule_Log(ctx, "notice", "Subscribed to command result ACL rejected events");
    }

    return VALKEYMODULE_OK;

}

// Module cleanup on unload
int ValkeyModule_OnUnload(ValkeyModuleCtx *ctx) {
    VALKEYMODULE_NOT_USED(ctx);
    
    // Shutdown audit logging system
    // flushes any pending writes and waits for background jobs to complete
    shutdownAuditLog();

    // Close file descriptor if open
    if (config.file_fd != -1) {
        close(config.file_fd);
        config.file_fd = -1;
    }
    
    // Close syslog if it was in use
    if (config.protocol == AUDIT_PROTOCOL_SYSLOG) {
        closelog();
    }
    
    // Free allocated memory
    if (config.file_path) {
        ValkeyModule_Free(config.file_path);
        config.file_path = NULL;
    }

    // Free filter systems
    freePrefixFilters();
    freeCustomCategories();
    freeUserCommands();
    ValkeyModule_Log(ctx, "notice", "Audit logging system shut down successfully");
    
    return VALKEYMODULE_OK;
}
