/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Copyright (C) 2014 Stony Brook University */

/*
 * This file contains the main function of the PAL loader, which loads and processes environment,
 * arguments and manifest.
 */

#include <stdint.h>
#include "api.h"
#include "pal.h"
#include "init.h"
#include "pal_error.h"
#include "pal_internal.h"
#include "pal_monitor_call.h"
#include "pal_svsm.h"
#include "pal_svsm_wake.h"
#include "pal_rtld.h"
#include "toml_utils.h"

#define MONITOR_PAGE_SIZE 4096

/* This vault's measured manifest declared [svsm.service], so it means to
 * be resident and the PAL's scheduler may Park it. See pal_threading.c's
 * park_on(). */
bool g_pal_svsm_is_service = false;
/* [svsm.app] resident = true (RESIDENT-APPS R1): this vault is a resident
 * app. Its first Park or Sleep is preceded by AppResident, so the monitor
 * puts it in the app class instead of the service table. Made from the
 * TRUSTLET (pal_svsm_app_ensure), never from the zygote: the class is per
 * process, and the trustlets are clones. */
bool g_pal_svsm_is_app = false;
/* [svsm.app] core, or -1: unpinned. */
int64_t g_pal_svsm_app_core = -1;
/* [svsm.app] dedicated = true: this app must run on a processor of its own
 * (AppResident rbx bit 62). The monitor keeps it parked until the host has
 * dedicated a core and assigned it there (`hostctl core dedicate/assign`),
 * and never places it on a shared one. */
bool g_pal_svsm_app_dedicated = false;
#define MANIFEST_START (void*)0x10000000000
typedef void (*loader_callback)(void);

/*
 * The address space the LibOS may allocate in.
 *
 * It starts at PML4 slot 11 and not at slot 8, because slots 8, 9 and 10
 * belong to the MONITOR - the model channel at 0x400_0000_0000, the GPU
 * heap at 0x480_0000_0000 and the device window at 0x500_0000_0000 - and
 * the monitor refuses any memory call that reaches one of them
 * (process_runtime/process/memory.rs, `monitor_slot_touched`).
 *
 * The overlap was harmless for as long as every allocation was small: the
 * LibOS hands them out from `memory_address_end` DOWNWARDS, and nothing
 * ever walked the 3 TiB needed to reach slot 10. Reservations changed
 * that in one step - V8 reserves 48 GB and then 32 GB four times - and
 * the first vault to do it marched straight into slot 8 and was refused,
 * which the program sees as an allocation failure it has no answer for.
 *
 * Slot 16 (channels) and slot 17 (the exception stacks) are above the end
 * and were already out of reach; this closes the bottom the same way.
 * What is left is 2.5 TiB, against a monitor pool of sixteen gigabytes.
 */
static void pal_initilize_memory() {

   g_pal_public_state.memory_address_start = (void*)0x58000000000;
   g_pal_public_state.memory_address_end = (void*)0x80000000000;
   g_pal_public_state.initial_mem_ranges_len = 100;
   /* The monitor is this PAL's only source of PAL_EVENT_QUIT: its notice
    * that an invoke of this vault was abandoned (monitor signals.rs
    * maybe_deliver_quit). There is no host signal path to gate. */
   g_pal_public_state.quit_is_trusted = true;

}

/*
 * The one CPU a vault has.
 *
 * Nothing filled this in before, so threads_cnt was 0 and every caller that
 * asks the system how many CPUs there are got zero back: os.cpu_count(),
 * len(sched_getaffinity(0)), nproc. A library that sizes a worker pool by
 * that divides by zero. /proc/cpuinfo was empty for the same reason.
 *
 * One thread on one core in one socket in one NUMA node is the truth as a
 * vault can see it: the monitor runs its single VMSA on whichever vCPU it
 * likes, and the threads in pal_threading.c share that one CPU. Caches and
 * NUMA distances are left empty rather than invented - /sys entries for them
 * simply do not appear, which is a shape Linux itself produces.
 */
static struct pal_cpu_thread_info g_topo_thread;
static struct pal_cpu_core_info   g_topo_core;
static struct pal_socket_info     g_topo_socket;
static struct pal_numa_node_info  g_topo_node;
static size_t                     g_topo_distance = 10;  /* local, as ACPI SLIT spells it */

static void pal_initialize_topology(void) {
    g_topo_thread.is_online = true;
    g_topo_thread.core_id   = 0;
    for (size_t i = 0; i < MAX_CACHES; i++)
        g_topo_thread.ids_of_caches[i] = (size_t)-1;   /* no cache is described */

    g_topo_core.socket_id = 0;
    g_topo_core.node_id   = 0;

    g_topo_node.is_online = true;
    for (size_t i = 0; i < HUGEPAGES_MAX; i++)
        g_topo_node.nr_hugepages[i] = 0;

    struct pal_topo_info* topo = &g_pal_public_state.topo_info;
    topo->caches_cnt     = 0;
    topo->caches         = NULL;
    topo->threads_cnt    = 1;
    topo->threads        = &g_topo_thread;
    topo->cores_cnt      = 1;
    topo->cores          = &g_topo_core;
    topo->sockets_cnt    = 1;
    topo->sockets        = &g_topo_socket;
    topo->numa_nodes_cnt = 1;
    topo->numa_nodes     = &g_topo_node;
    topo->numa_distance_matrix = &g_topo_distance;
}

/*
 * What /proc/cpuinfo says about that CPU. Read out of CPUID, which reaches
 * the monitor as a reflected #VC and is answered from the SNP CPUID page.
 * The vendor and brand strings must exist because /proc/cpuinfo prints them
 * with %s; when the CPUID page has no brand leaves, say so rather than print
 * whatever happened to be in the buffer.
 */
static const char* g_cpu_vendor = "Unknown";
static char g_cpu_brand[49];

static void pal_initialize_cpu_info(void) {
    static char vendor[13];
    uint32_t words[4];

    cpuid(0, 0, words);
    uint32_t max_leaf = words[0];
    memcpy(&vendor[0], &words[1], 4);   /* ebx */
    memcpy(&vendor[4], &words[3], 4);   /* edx */
    memcpy(&vendor[8], &words[2], 4);   /* ecx */
    vendor[12] = '\0';
    if (vendor[0])
        g_cpu_vendor = vendor;

    uint64_t family = 0, model = 0, stepping = 0;
    if (max_leaf >= 1) {
        cpuid(1, 0, words);
        uint32_t eax = words[0];
        family   = (eax >> 8) & 0xf;
        model    = (eax >> 4) & 0xf;
        stepping = eax & 0xf;
        if (family == 0xf)
            family += (eax >> 20) & 0xff;
        if (family == 0xf || family == 0x6)
            model += ((eax >> 16) & 0xf) << 4;
    }

    cpuid(0x80000000, 0, words);
    if (words[0] >= 0x80000004) {
        for (uint32_t leaf = 0x80000002, off = 0; leaf <= 0x80000004; leaf++, off += 16) {
            cpuid(leaf, 0, words);
            memcpy(&g_cpu_brand[off], words, 16);
        }
        g_cpu_brand[48] = '\0';
    }
    if (!g_cpu_brand[0])
        memcpy(g_cpu_brand, "Unknown", sizeof("Unknown"));

    g_pal_public_state.cpu_info.cpu_vendor   = g_cpu_vendor;
    g_pal_public_state.cpu_info.cpu_brand    = g_cpu_brand;
    g_pal_public_state.cpu_info.cpu_family   = family;
    g_pal_public_state.cpu_info.cpu_model    = model;
    g_pal_public_state.cpu_info.cpu_stepping = stepping;
    g_pal_public_state.cpu_info.cpu_bogomips = _PalGetBogomips();
}

noreturn void pal_svsm_main(void) 
{

	uint64_t instance_id = 0; // Will be initialized in pal_main via _PalRandomBitsRead function
	PAL_HANDLE parent_process = NULL;
	PAL_HANDLE first_thread;
	const char** arguments;
	const char** environments;
	loader_callback callback;
    int ret;

	first_thread = NULL;
	__UNUSED(arguments);
	__UNUSED(environments);
	__UNUSED(callback);

    /* we don't yet have a TCB in the GS register, but GCC's stack protector will look for a canary
     * at gs:[0x8] in functions called below, so let's install a dummy TCB with a default canary */
    PAL_SVSM_TCB dummy_tcb_for_stack_protector = { 0 };
    dummy_tcb_for_stack_protector.common.self = &dummy_tcb_for_stack_protector.common;
    ret = pal_svsm_set_tcb(&dummy_tcb_for_stack_protector.common);
    if (ret < 0) {
        /* We failed to install a TCB (and haven't applied relocations yet), so no other code will
         * work anyway */
        pal_svsm_fail("pal_svsm_set_tcb() failed: ", ret);;
    }

    /* Before anything asks the time. Until this runs, a tick is counted as a
     * microsecond and every duration is wrong by whatever the clock rate is. */
    pal_svsm_time_init();

    uint64_t start_time;
    ret = _PalSystemTimeQuery(&start_time);
    if(ret < 0)
        pal_svsm_fail("_PalSystemTimeQuery() failed: ", ret);

    ret = setup_pal_binary();
    if(ret < 0){
        INIT_FAIL("Pal reallocation failed %d", ret);
    }


    call_init_array();

    g_pal_public_state.alloc_align = MONITOR_PAGE_SIZE;
    assert(IS_POWER_OF_2(g_pal_public_state.alloc_align)); //Not required since the page size is fixed

    //TODO: Check if froce stack to grow is required

    //TODO: Memory?
    pal_initilize_memory();
    // We use random provided by hardware

    // TODO: Get arguments
    int first_process = 1;


    // Setting binary name
    set_pal_binary_name("SVSMOS");

    // TODO: Verify Hardware

    // For now we are always the first process
    // Since arguments are not processed

    if (first_process) {
        // TODO:
    }
    init_slab_mgr();
    //pal_svsm_fail("After slab", 0);

    pal_initialize_topology();
    pal_initialize_cpu_info();

    /* Threads in a vault are cooperative contexts, not CPUs; see
     * pal_threading.c. LibOS reads this to decide whether a spin that waits
     * on another thread has to yield. */
    g_pal_public_state.cooperative_threading = true;

    /* Needs the slab allocator, and has to be in place before anything can
     * block or spin - which includes everything below. */
    ret = pal_svsm_threading_init(&first_thread);
    if (ret < 0)
        pal_svsm_fail("pal_svsm_threading_init() failed: ", ret);

    /* Tell the monitor where to bring a fault it will not handle itself.
     * From here on a SIGSEGV in this vault reaches the application instead
     * of retiring it from outside. */
    pal_svsm_exception_init();

    void* raw_manifest = MANIFEST_START;
    g_pal_common_state.raw_manifest_data = raw_manifest;
    char errbuf[256];
    //pal_svsm_fail("Test error", 0);

    // Parsing the Manifest located at a fixed address
    g_pal_public_state.manifest_root = toml_parse(raw_manifest, errbuf, sizeof(errbuf));
    if(!g_pal_public_state.manifest_root)
        INIT_FAIL_MANIFEST(errbuf);

    /* Runtime images (LibOS/runtime split): the monitor mapped them at zygote creation,
       ask where. The LibOS mounts them in init_fs(). */
    for (size_t i = 0; i < PAL_MAX_RUNTIME_IMAGES; i++) {
        void* base = NULL;
        size_t size = 0;
        pal_svsm_runtime_info(i, &base, &size);
        g_pal_public_state.runtime_images[i].base = base;
        g_pal_public_state.runtime_images[i].size = size;
        if (!size)
            break;
    }

    /* The lineage's shared filesystem (PLAN.md "vaultfs"), when the manifest
     * asks for one. Gated on the manifest key rather than always asked,
     * because the region costs real pool and most vaults share with nobody -
     * and because the default must stay "no region", so that adding this
     * changes nothing for a vault that does not mention it.
     *
     * `fs.lineage_pages = 0` is a request for the monitor's default size; the
     * key being ABSENT is a request for no region at all. The two are
     * different answers and a missing key cannot be read as 0. */
    {
        int64_t lineage_pages = -1;
        toml_table_t* manifest_fs = toml_table_in(g_pal_public_state.manifest_root, "fs");
        if (manifest_fs && toml_int_in(manifest_fs, "lineage_pages",
                                       /*defaultval=*/-1, &lineage_pages) < 0)
            INIT_FAIL("Cannot parse 'fs.lineage_pages'");
        /* The REQUEST only. Asking the monitor here would be wrong: this
         * code runs in the ZYGOTE, which is cloned copy-on-write into every
         * instance, so a region acquired now would be inherited by every
         * instance of this zygote and two unrelated invocations would share
         * one filesystem. The LibOS asks on first use instead, by which
         * time the caller is the running instance. */
        g_pal_public_state.lineage_fs.pages = lineage_pages;
    }

    /* What this vault offers other vaults, if anything - the declaration
     * that makes it a service. From the manifest, so it is measured: a
     * vault cannot decide at runtime that it is something else. A device is
     * one thing to provide and by far the most machinery, but a vault that
     * offers a model, a key or an answer is a service on the same terms and
     * needs none of what follows. */
    toml_table_t* manifest_svsm_early = toml_table_in(g_pal_public_state.manifest_root, "svsm");
    if (manifest_svsm_early) {
        char* service_name = NULL;
        if (toml_string_in(manifest_svsm_early, "service", &service_name) == 0 && service_name) {
            uint64_t packed = 0;
            for (size_t i = 0; i < 8 && service_name[i]; i++)
                packed |= (uint64_t)(unsigned char)service_name[i] << (i * 8);
            /* How urgent this service is, 0..7, higher being more
             * urgent. From the manifest for the same reason the name is:
             * a vault that could raise its own priority at runtime would
             * make the scheduler's guarantees mean nothing, and an
             * attestation covering the manifest covers this with it.
             * Absent = 4, the middle. */
            int64_t priority = 4;
            toml_int_in(manifest_svsm_early, "priority", 4, &priority);
            if (priority < 0) priority = 0;
            if (priority > 7) priority = 7;
            if (packed) {
                pal_svsm_service_declare(packed, (uint64_t)priority);
                /* And remember it, because it is the PAL's only honest
                 * answer to "does this vault MEAN to be resident?". A
                 * Park ends a host invoke and hands the host GETRESULT;
                 * for a service that is how it becomes resident, and for
                 * an ordinary vault it would return a result nobody
                 * wrote. The manifest says which this is, and the
                 * manifest is measured. */
                g_pal_svsm_is_service = true;
            }
            free(service_name);
        }
    }

    /* Does this image run inference? 512 pages at INFERENCE_VADDR in
     * every trustlet of this lineage, or none - it used to be 2.00 of the
     * 2.09 MiB a trustlet cost at creation, whether or not it ever ran
     * inference, and almost none do.
     *
     * A trait of the image and not a runtime request, for a reason that
     * is not about policy: the inference client writes the context page
     * at INFERENCE_VADDR and only then calls REGISTER, so the first the
     * monitor could otherwise hear of it is after the vault has faulted.
     * Measured, like the service name above.
     *
     *   [svsm.inference]
     *   enabled = true
     */
    if (manifest_svsm_early) {
        toml_table_t* inf = toml_table_in(manifest_svsm_early, "inference");
        if (inf) {
            bool enabled = false;
            if (toml_bool_in(inf, "enabled", false, &enabled) < 0)
                pal_svsm_fail("svsm.inference.enabled is not a boolean", 0);
            if (enabled && pal_svsm_inference_declare(1) < 0)
                pal_svsm_fail("svsm.inference: the monitor refused the declaration", 0);
        }
    }

    /* Is this vault a resident app (RESIDENT-APPS R1)?
     *
     *   [svsm.app]
     *   resident = true
     *
     * Measured with the manifest, like [svsm.service]: an app parks (its
     * first Park ends the host invoke that started it), so the PAL must
     * know the vault means to be resident. */
    if (manifest_svsm_early) {
        toml_table_t* app = toml_table_in(manifest_svsm_early, "app");
        if (app) {
            bool resident = false;
            if (toml_bool_in(app, "resident", false, &resident) < 0)
                pal_svsm_fail("svsm.app.resident is not a boolean", 0);
            g_pal_svsm_is_app = resident;
            /*   core = N   (optional): pin the app to processor N - its home
             * never moves, nobody steals it. Measured; the monitor refuses a
             * core that is not an eligible home (the service core, a driver
             * domain's processor). Absent: spread, and rebalanced by load. */
            int64_t core = -1;
            if (toml_int_in(app, "core", -1, &core) < 0 || core < -1 || core > 63)
                pal_svsm_fail("svsm.app.core is not a processor 0..63", 0);
            g_pal_svsm_app_core = core;
            /*   dedicated = true   (optional): a processor of its own. Measured,
             * so the requirement is in the vault's identity; WHICH core is host
             * policy (`hostctl core assign`). Only for a resident app. */
            bool dedicated = false;
            if (toml_bool_in(app, "dedicated", false, &dedicated) < 0)
                pal_svsm_fail("svsm.app.dedicated is not a boolean", 0);
            if (dedicated && !resident)
                pal_svsm_fail("svsm.app.dedicated needs svsm.app.resident = true", 0);
            g_pal_svsm_app_dedicated = dedicated;
        }
    }

    /* The syscall profile (MicroVault notes/sched/LIBOS-SYSCALL-PROFILE.md):
     *
     *   [svsm]
     *   debug = true              # [vault] debug (vaultkraft writes it): required
     *   syscall_profile = true
     *
     * Per syscall number the count and the wall, monitor-call and park time,
     * published to the monitor's GetStat (VAULT_PROF) - so only for a debug
     * vault, which says so in its measured manifest. */
    if (manifest_svsm_early) {
        bool debug = false, profile = false;
        if (toml_bool_in(manifest_svsm_early, "debug", false, &debug) < 0)
            pal_svsm_fail("svsm.debug is not a boolean", 0);
        if (toml_bool_in(manifest_svsm_early, "syscall_profile", false, &profile) < 0)
            pal_svsm_fail("svsm.syscall_profile is not a boolean", 0);
        if (profile && !debug)
            pal_svsm_fail("svsm.syscall_profile needs svsm.debug = true (a [vault] debug vault)", 0);
        if (profile && !pal_svsm_profile_start())
            log_warning("svsm.syscall_profile: the monitor did not take the table (not a debug_calls build) - no profile");
    }

    /* Thread reuse (MicroVault notes/libos/THREAD-REUSE.md; owner 2026-11-23):
     *
     *   [svsm]
     *   thread_cache = 16     # exited threads' stacks kept per process, 0..64;
     *                         # 0 = every thread allocates and frees its own
     *
     * The same key sizes the LibOS's caches (libos_thread.c). In a debug vault
     * every cached block is poisoned on the way in, so the lane can see that
     * the scrub on the way out removed it (thread_kit_scrubbed). */
    {
        int64_t cap = PAL_SVSM_THREAD_CACHE_DEFAULT;
        bool debug = false;
        if (manifest_svsm_early) {
            if (toml_int_in(manifest_svsm_early, "thread_cache", PAL_SVSM_THREAD_CACHE_DEFAULT,
                            &cap) < 0 || cap < 0 || cap > PAL_SVSM_THREAD_CACHE_MAX)
                pal_svsm_fail("svsm.thread_cache must be an integer 0..64", 0);
            if (toml_bool_in(manifest_svsm_early, "debug", false, &debug) < 0)
                pal_svsm_fail("svsm.debug is not a boolean", 0);
        }
        pal_svsm_thread_cache_init((int)cap, debug);
    }

    /* O(1) wake (MicroVault notes/libos/O1-WAKE.md; owner GO 2026-11-27):
     *
     *   [svsm]
     *   o1_wake = false       # the DEFAULT since 2026-11-28 (owner): the old
     *                         # scheduler - a wake readies every poller, every pass
     *                         # re-tests them all, every thread's arms go to the
     *                         # park; true opts in to the O(1) wake (A + B). The
     *                         # mux-credit routings (a67a819d, 864f12ef) are not
     *                         # behind it: correctness fixes, always on
     *   poll_scan_us = 20     # while another context can run, blocked pollers
     *                         # are re-tested at most this often; 0 = every pass
     *   o1_cover = false      # C, notify-covered parks: OFF by default (owner
     *                         # 2026-11-27: unexplained 0.3-1 s stalls in the DSB
     *                         # smokes with it); true turns it on
     */
    if (manifest_svsm_early) {
        bool o1 = false;   /* off by default (owner 2026-11-28); see g_pal_svsm_o1_wake */
        int64_t scan = PW_SCAN_INTERVAL_US_DEFAULT;
        if (toml_bool_in(manifest_svsm_early, "o1_wake", false, &o1) < 0)
            pal_svsm_fail("svsm.o1_wake is not a boolean", 0);
        if (toml_int_in(manifest_svsm_early, "poll_scan_us", PW_SCAN_INTERVAL_US_DEFAULT, &scan) < 0
                || scan < 0 || scan > 100000)
            pal_svsm_fail("svsm.poll_scan_us must be an integer 0..100000", 0);
        bool cover = false;
        if (toml_bool_in(manifest_svsm_early, "o1_cover", false, &cover) < 0)
            pal_svsm_fail("svsm.o1_cover is not a boolean", 0);
        g_pal_svsm_o1_wake = o1;
        g_pal_svsm_o1_cover = cover;
        g_pal_svsm_poll_scan_us = (uint64_t)scan;
        /* o1_audit_us = N: diagnosis only - every N us wake the blocked pollers
         * the scheduler's test calls not ready and count those whose own look
         * says ready (pal_net o1_miss). 0 = off. */
        int64_t audit = 0;
        if (toml_int_in(manifest_svsm_early, "o1_audit_us", 0, &audit) < 0
                || audit < 0 || audit > 10000000)
            pal_svsm_fail("svsm.o1_audit_us must be an integer 0..10000000", 0);
        g_pal_svsm_o1_audit_us = (uint64_t)audit;
        /* park_linger_us = N: with nothing runnable, re-test the blocked waiters for up to N us before a
         * park (owner GO 2026-11-28: a front end - nginx - parked ~35% more per request under the O(1)
         * wake). 0 = off, the default: no change. */
        int64_t linger = 0;
        if (toml_int_in(manifest_svsm_early, "park_linger_us", 0, &linger) < 0 || linger < 0 || linger > 1000000)
            pal_svsm_fail("svsm.park_linger_us must be an integer 0..1000000", 0);
        g_pal_svsm_park_linger_us = (uint64_t)linger;
    }

    /* Raw `syscall` fast paths (MicroVault notes/sched/SYSCALL-FASTPATH.md;
     * owner 2026-11-17: each opt-in, measured):
     *
     *   [svsm]
     *   ud_direct = true        # option 2: #UD straight to this PAL's
     *                           # trampoline at CPL3 (no monitor). Go-only:
     *                           # the hardware frame lands below rsp, in a
     *                           # SysV red zone (vaultkraft enforces it)
     *   syscall_direct = true   # option 2b: SYSCALL enabled, through a
     *                           # monitor stub straight to the LibOS entry
     *
     * Asked with a second SetExceptionEntry now that the manifest is read;
     * a monitor without them grants nothing and every raw syscall keeps
     * the #UD path (the fallback), so this only warns. */
    if (manifest_svsm_early) {
        bool ud_direct = false, syscall_direct = false;
        if (toml_bool_in(manifest_svsm_early, "ud_direct", false, &ud_direct) < 0)
            pal_svsm_fail("svsm.ud_direct is not a boolean", 0);
        if (toml_bool_in(manifest_svsm_early, "syscall_direct", false, &syscall_direct) < 0)
            pal_svsm_fail("svsm.syscall_direct is not a boolean", 0);
        if (ud_direct || syscall_direct) {
            uint64_t want = (ud_direct ? 1 : 0) | (syscall_direct ? 2 : 0);
            uint64_t got = pal_svsm_exception_ask_fast(want);
            if ((want & 1) && !(got & PAL_SVSM_CAP_UD_DIRECT))
                log_warning("svsm.ud_direct: the monitor did not grant it (raw syscalls trap as before)");
            if ((want & 2) && !(got & PAL_SVSM_CAP_SYSCALL_DIRECT))
                log_warning("svsm.syscall_direct: the monitor did not grant it (raw syscalls trap as before)");
        }
    }

    /* Does this image compile code at run time?
     *
     *   [svsm.jit]
     *   enabled = true
     *
     * Without it a vault still gets executable pages - every ELF has
     * text - but never a page that is writable and executable at the
     * same moment, which is the one thing a JIT needs and the one thing
     * that turns a memory bug into code execution. It is a trait of the
     * IMAGE and not a runtime request for the obvious reason: a vault
     * that could ask for it later would be asking after the attestation
     * that said it could not.
     */
    if (manifest_svsm_early) {
        toml_table_t* jit = toml_table_in(manifest_svsm_early, "jit");
        if (jit) {
            bool enabled = false;
            if (toml_bool_in(jit, "enabled", false, &enabled) < 0)
                pal_svsm_fail("svsm.jit.enabled is not a boolean", 0);
            if (enabled && pal_svsm_jit_declare(1) < 0)
                pal_svsm_fail("svsm.jit: the monitor refused the declaration", 0);
        }
    }

    /* The stuck-child diagnosis (owner, 2026-10-20), never in production:
     *
     *   [svsm]
     *   fork_report = true
     *
     * makes every fork say, before its snapshot, which of the OTHER contexts
     * hold LibOS locks (counted, and paused across a blocking wait) and where
     * each is parked (pal_svsm_threads_report_holds). */
    if (manifest_svsm_early) {
        bool fr = false;
        if (toml_bool_in(manifest_svsm_early, "fork_report", false, &fr) < 0)
            pal_svsm_fail("svsm.fork_report is not a boolean", 0);
        g_pal_svsm_fork_report = fr;
    }
    /* The wedge diagnosis (socialNetwork pilot, 2026-11-19), never in
     * production: `svsm.stall_report = true` makes a vault whose threads have
     * all been blocked for 5 s say what each one is blocked in, at most every
     * 30 s (pal_svsm_stall_report). */
    if (manifest_svsm_early) {
        bool sr = false;
        if (toml_bool_in(manifest_svsm_early, "stall_report", false, &sr) < 0)
            pal_svsm_fail("svsm.stall_report is not a boolean", 0);
        g_pal_svsm_stall_report = sr;
    }

    /* Does this image run with AVX-512?
     *
     *   [svsm.avx512]
     *   enabled = true
     *
     * A vault runs at XCR0 0x7 (x87, SSE, AVX) unless its image asks for
     * 0xE7, and the monitor answers CPUID leaf 0xD and leaf 7 for the XCR0
     * its VMSA has. So this is asked here, before the LibOS and glibc read
     * either; the one reader before it, the preemption save area, reads
     * again. Asked ALWAYS, 0 when the manifest does not ask for 1: the
     * monitor takes the zygote's first answer as the decision and refuses
     * any later call, so nothing that runs after this point can change
     * the ISA. Refused, not ignored, on a hosted vault or a host without
     * AVX-512: the vault fails rather than run as an image it is not.
     */
    {
        bool avx512_on = false;
        toml_table_t* avx512 = manifest_svsm_early
                               ? toml_table_in(manifest_svsm_early, "avx512") : NULL;
        if (avx512 && toml_bool_in(avx512, "enabled", false, &avx512_on) < 0)
            pal_svsm_fail("svsm.avx512.enabled is not a boolean", 0);
        if (pal_svsm_avx512_declare(avx512_on ? 1 : 0) < 0 && avx512_on)
            pal_svsm_fail("svsm.avx512: the monitor refused the declaration", 0);
        if (avx512_on)
            pal_svsm_xstate_refresh();
    }
    /* svsm.console: where this vault's console goes (docs/vault-console.md).
     *
     *   [svsm]
     *   console = "monitor"      # or "none", the default
     *
     * The monitor console is host-readable, so a vault's stdout reaches it
     * only when its measured manifest says so - then prefixed with the
     * vault's id, escaped and rate-limited by the monitor, whatever
     * log_level is. Declared ALWAYS, once, in the zygote, as svsm.avx512
     * is: the monitor takes the first answer as the decision. Anything but
     * "none" or "monitor" - another word, a number, a table - fails the
     * vault rather than mean either. */
    {
        uint64_t console = 0;
        char* console_v = NULL;
        if (manifest_svsm_early && (toml_table_in(manifest_svsm_early, "console")
                                    || toml_array_in(manifest_svsm_early, "console")))
            pal_svsm_fail("svsm.console is not a string", 0);
        if (manifest_svsm_early && toml_string_in(manifest_svsm_early, "console", &console_v) < 0)
            pal_svsm_fail("svsm.console is not a string", 0);
        if (console_v) {
            bool is_none = !strcmp(console_v, "none");
            bool is_monitor = !strcmp(console_v, "monitor");
            free(console_v);
            if (!is_none && !is_monitor)
                pal_svsm_fail("svsm.console must be \"none\" or \"monitor\"", 0);
            console = is_monitor ? 1 : 0;
        }
        if (pal_svsm_console_declare(console) < 0 && console)
            pal_svsm_fail("svsm.console: the monitor refused the declaration", 0);
        g_pal_svsm_console_monitor = console == 1;
    }
    /* end of svsm.console */

    /* The reservation table's cap (notes/mem/RESERVATION-CHUNKS.md):
     *
     *   [svsm]
     *   max_reservation_pages = N     # 1..64 pages of 170 entries; default 7
     *
     * A thread costs two entries (its stack and the guard below it), so a
     * thread-per-connection server with ~600 live threads wants more than the
     * default. Declared once, in the zygote; the monitor seals it at Finalize
     * and the clones inherit it. Absent: nothing is declared, the monitor's
     * default applies (and a monitor without the call is not asked). */
    if (manifest_svsm_early) {
        int64_t rp = -1;
        if (toml_int_in(manifest_svsm_early, "max_reservation_pages", -1, &rp) < 0)
            pal_svsm_fail("svsm.max_reservation_pages is not an integer", 0);
        if (rp != -1) {
            if (rp < 1 || rp > 64)
                pal_svsm_fail("svsm.max_reservation_pages must be 1..64", (int)rp);
            if (pal_svsm_resv_cap_declare((uint64_t)rp) < 0)
                pal_svsm_fail("svsm.max_reservation_pages: the monitor refused the declaration",
                              (int)rp);
        }
    }
#line 427

    /* What the APPS on this base image may claim in their own frames -
     * the delegate envelope (PLAN.md phase 2). One base zygote serves
     * many apps, each app's frame carries its claims, and the monitor
     * seals them at create; this is the measured bound on what such a
     * claim may say. An app cannot widen it, and declaring one LOCKS this
     * image out of sealing a channel policy of its own, because that
     * policy would be inherited by every app on it.
     *
     *   [svsm.delegate]
     *   policy = true                   # apps may seal a channel policy
     *   device = false                  # apps on a DRIVER image: see below
     *   endpoints = ["echo"]            # the only names an app may offer
     *   max_accepts = 2                 # ceilings a claim may not exceed
     *   max_channels = 8
     *   levels = [0, 1, 3]
     *   guest_visible = false
     */
    if (manifest_svsm_early) {
        toml_table_t* del = toml_table_in(manifest_svsm_early, "delegate");
        if (del) {
            static uint8_t delegate_record[0x0C + 8 * 32] __attribute__((aligned(4096)));
            memset(delegate_record, 0, sizeof(delegate_record));
            memcpy(delegate_record, "MVD1", 4);
            bool allow_policy = false, allow_device = false, guest_visible = false;
            if (toml_bool_in(del, "policy", false, &allow_policy) < 0)
                pal_svsm_fail("svsm.delegate.policy is not a boolean", 0);
            if (toml_bool_in(del, "device", false, &allow_device) < 0)
                pal_svsm_fail("svsm.delegate.device is not a boolean", 0);
            if (toml_bool_in(del, "guest_visible", false, &guest_visible) < 0)
                pal_svsm_fail("svsm.delegate.guest_visible is not a boolean", 0);
            int64_t max_accepts = 0, max_channels = 0;
            toml_int_in(del, "max_accepts", 0, &max_accepts);
            toml_int_in(del, "max_channels", 0, &max_channels);
            if (max_accepts < 0 || max_accepts > 8)
                pal_svsm_fail("svsm.delegate.max_accepts is outside 0..8", (int)max_accepts);
            /* Any u16 (PLATFORM-LIMITS.md rev. 2): what a vault can hold is
             * derived from its free IPC windows, the policy only lowers it. */
            if (max_channels < 0 || max_channels > 0xFFFF)
                pal_svsm_fail("svsm.delegate.max_channels is outside 0..65535", (int)max_channels);
            delegate_record[0x04] = allow_policy;
            delegate_record[0x05] = allow_device;
            delegate_record[0x06] = (uint8_t)max_accepts;
            /* Which levels a claimed accept rule may admit. Absent means
             * the monitor's default (0, 1 and 3 - never the guest's). */
            uint8_t levels = 0;
            toml_array_t* lv = toml_array_in(del, "levels");
            if (lv) {
                for (int i = 0; ; i++) {
                    toml_datum_t d = toml_int_at(lv, i);
                    if (!d.ok)
                        break;
                    if (d.u.i < 0 || d.u.i > 3)
                        pal_svsm_fail("svsm.delegate.levels holds a level that is not 0..3",
                                      (int)d.u.i);
                    levels |= (uint8_t)(1u << d.u.i);
                }
            }
            delegate_record[0x07] = levels;
            delegate_record[0x08] = (uint8_t)(max_channels & 0xFF);
            delegate_record[0x09] = (uint8_t)((max_channels >> 8) & 0xFF);
            delegate_record[0x0A] = guest_visible;
            /* The endpoint names an app may offer. No list means an app
             * may offer nothing - it can still CONNECT OUT, which needs
             * no policy of its own. */
            int n_names = 0;
            toml_array_t* eps = toml_array_in(del, "endpoints");
            if (eps) {
                for (int i = 0; ; i++) {
                    toml_datum_t d = toml_string_at(eps, i);
                    if (!d.ok)
                        break;
                    if (n_names >= 8)
                        pal_svsm_fail("svsm.delegate.endpoints has more than 8 names", 0);
                    size_t n = strlen(d.u.s);
                    if (n == 0 || n > 32)
                        pal_svsm_fail("svsm.delegate.endpoints holds an empty or "
                                      "over-long name", (int)n);
                    memcpy(delegate_record + 0x0C + n_names * 32, d.u.s, n);
                    n_names++;
                    free(d.u.s);
                }
            }
            delegate_record[0x0B] = (uint8_t)n_names;
            if (pal_svsm_delegate(delegate_record, 0x0C + n_names * 32) != 0)
                pal_svsm_fail("svsm.delegate: the monitor refused the envelope", 0);
        }
    }

    /* And what it offers other VAULTS: the channel policy (PLAN.md,
     * "Vault-to-vault channels and an optional router"). Sealed here, from
     * the measured manifest, before any application code runs - that is
     * what makes "who may connect to me, and on what terms" part of what an
     * attestation covers rather than something a vault decides at runtime.
     *
     * The record is packed little-endian, exactly as `ipc::seal_policy`
     * reads it. Anything malformed stops the vault here: a policy that
     * silently fell back to "no channels" would look like a working vault
     * that nobody can reach.
     *
     *   [svsm]
     *   name = "kv"                     # who this vault is, to others
     *   [svsm.endpoint]                 # omit to offer nothing
     *   id = "rpc"
     *   direction = "both"              # both | in | out
     *   in  = { slot = 256, depth = 64 }
     *   out = { slot = 256, depth = 64 }
     *   max_channels = 64
     *   guest_visible = false
     *   [[svsm.accept]]                 # who may connect; none = nobody
     *   name = "frontend"               # or any = true, or same = true,
     *   pin = "function:<128 hex>"      # or a measurement to pin
     *   levels = [1, 3]                 # default: 0, 1 and 3, never 2
     *   max = 4                         # channels per requester instance
     */
    if (manifest_svsm_early) {
        /* Page-aligned: the monitor copies the record from one page,
         * which is all a call argument may span. */
        static uint8_t policy_record[0x44 + 8 * 0x68] __attribute__((aligned(4096)));
        memset(policy_record, 0, sizeof(policy_record));
        memcpy(policy_record, "VCP1", 4);
        bool wanted = false;

        char* vault_name = NULL;
        if (toml_string_in(manifest_svsm_early, "name", &vault_name) == 0 && vault_name) {
            size_t n = strlen(vault_name);
            if (n > 32)
                pal_svsm_fail("svsm.name is longer than 32 bytes", 0);
            memcpy(policy_record + 0x04, vault_name, n);
            wanted = true;
            free(vault_name);
        }

        /* [svsm.net]: who this vault may open a socket to. Measured, like
         * everything else a vault claims about itself - `socket()` works
         * without it, `connect()` does not, and the attestation says so.
         *
         *   [svsm.net]
         *   service  = "echo"      # the name that vault declares
         *   endpoint = "rpc"       # which of its endpoints
         */
        toml_table_t* net = toml_table_in(manifest_svsm_early, "net");
        if (net) {
            char* svc = NULL;
            if (toml_string_in(net, "service", &svc) != 0 || !svc)
                pal_svsm_fail("svsm.net needs a service name", 0);
            size_t n = strlen(svc);
            if (n == 0 || n > sizeof(g_pal_svsm_net_name))
                pal_svsm_fail("svsm.net.service is empty or longer than 32 bytes", (int)n);
            memcpy(g_pal_svsm_net_name, svc, n);
            free(svc);

            char* nep = NULL;
            if (toml_string_in(net, "endpoint", &nep) != 0 || !nep)
                pal_svsm_fail("svsm.net needs an endpoint", 0);
            uint64_t packed = 0;
            for (size_t i = 0; i < 8 && nep[i]; i++)
                packed |= (uint64_t)(unsigned char)nep[i] << (i * 8);
            if (!packed)
                pal_svsm_fail("svsm.net.endpoint is empty", 0);
            g_pal_svsm_net_endpoint = packed;
            free(nep);

            /* Whether that service is a NETWORK service - one that will
             * open a TCP connection on this vault's behalf - or just
             * another vault on the other end of a pipe. It changes what
             * `connect()` puts on the wire first (the MVN1 record in
             * tools/netsvc/src/mvnet.h), so it is measured rather than
             * guessed: a vault that started speaking a protocol its peer
             * does not know would hand it the application's first bytes
             * as if they were an address.
             *
             *   protocol = "mvnet"   # absent = a raw channel to a peer
             */
            char* proto = NULL;
            if (toml_string_in(net, "protocol", &proto) == 0 && proto) {
                if (!strcmp(proto, "mvnet"))
                    g_pal_svsm_net_protocol = 1;
                else
                    pal_svsm_fail("svsm.net.protocol: only \"mvnet\" is known", 0);
                free(proto);
            }
        }

        /* [[svsm.peer]]: the vaults this one may dial BY ADDRESS (DSB M1,
         * notes/deathstar/CHANNEL-SUBSCRIBE.md §4.1). Measured, so a verifier
         * reading the manifest sees every peer the vault may reach, and
         * neither the host nor the application can add one.
         *
         *   [svsm]
         *   address = "10.233.70.10"        # optional: this vault's IPv4
         *   [[svsm.peer]]
         *   service  = "search"             # the peer's [svsm] name
         *   endpoint = "rpc"                # its [svsm.endpoint] id
         *   address  = "10.233.70.11:8082"  # what the app dials; port "*" = any
         *   pin      = "vault_id:<128 hex>" # optional: grant by vault_id
         *   conns    = 64                   # optional: open connections at most
         *
         * Every check fails the vault at init, as [svsm.net]'s do. */
        {
            char* self = NULL;
            if (toml_string_in(manifest_svsm_early, "address", &self) == 0 && self) {
                uint16_t unused;
                if (pal_svsm_parse_addr(self, false, g_pal_svsm_self_addr, &unused) != 0)
                    pal_svsm_fail("svsm.address is not a dotted IPv4 address", 0);
                free(self);
            }
            toml_array_t* peers = toml_array_in(manifest_svsm_early, "peer");
            int np = peers ? toml_array_nelem(peers) : 0;
            if (np > PAL_SVSM_MAX_PEERS)
                pal_svsm_fail("svsm.peer has more than 32 entries", np);
            for (int i = 0; i < np; i++) {
                toml_table_t* t = toml_table_at(peers, i);
                if (!t)
                    pal_svsm_fail("svsm.peer holds something that is not a table", i);
                struct pal_svsm_peer* p = &g_pal_svsm_peers[i];
                char* str = NULL;
                if (toml_string_in(t, "service", &str) != 0 || !str)
                    pal_svsm_fail("svsm.peer needs a service name", i);
                size_t n = strlen(str);
                if (n == 0 || n > sizeof(p->service))
                    pal_svsm_fail("svsm.peer.service is empty or longer than 32 bytes", i);
                memcpy(p->service, str, n);
                free(str);
                str = NULL;
                if (toml_string_in(t, "endpoint", &str) != 0 || !str)
                    pal_svsm_fail("svsm.peer needs an endpoint", i);
                n = strlen(str);
                if (n == 0 || n > 8)
                    pal_svsm_fail("svsm.peer.endpoint is empty or longer than 8 bytes", i);
                for (size_t k = 0; k < n; k++)
                    p->endpoint |= (uint64_t)(unsigned char)str[k] << (k * 8);
                free(str);
                str = NULL;
                if (toml_string_in(t, "address", &str) != 0 || !str)
                    pal_svsm_fail("svsm.peer needs an address", i);
                if (pal_svsm_parse_addr(str, true, p->ip, &p->port) != 0)
                    pal_svsm_fail("svsm.peer.address is not a.b.c.d:port or a.b.c.d:*", i);
                free(str);
                str = NULL;
                if (toml_string_in(t, "pin", &str) == 0 && str) {
                    if (strncmp(str, "vault_id:", 9) || strlen(str + 9) != 128)
                        pal_svsm_fail("svsm.peer.pin is not vault_id:<128 hex>", i);
                    for (int b = 0; b < 64; b++) {
                        uint8_t byte = 0;
                        for (int half = 0; half < 2; half++) {
                            char c = str[9 + b * 2 + half];
                            uint8_t v;
                            if (c >= '0' && c <= '9') v = (uint8_t)(c - '0');
                            else if (c >= 'a' && c <= 'f') v = (uint8_t)(c - 'a' + 10);
                            else if (c >= 'A' && c <= 'F') v = (uint8_t)(c - 'A' + 10);
                            else pal_svsm_fail("svsm.peer.pin is not vault_id:<128 hex>", i);
                            byte = (uint8_t)(byte << 4 | v);
                        }
                        p->vault_id[b] = byte;
                    }
                    p->pinned = true;
                    free(str);
                }
                int64_t conns = 0;
                if (toml_int_in(t, "conns", 0, &conns) < 0 || conns < 0 || conns > 65535)
                    pal_svsm_fail("svsm.peer.conns is not an integer 0..65535", i);
                p->conns_max = (uint32_t)conns;
                /* No two entries on the same ip:port, and no ip:* that
                 * swallows another peer's ip:port - either would make where
                 * a connect goes depend on the order of the table. */
                for (int j = 0; j < i; j++) {
                    const struct pal_svsm_peer* q = &g_pal_svsm_peers[j];
                    if (memcmp(p->ip, q->ip, 4))
                        continue;
                    if (p->port == q->port)
                        pal_svsm_fail("svsm.peer: two entries have the same address", i);
                    if (!p->port || !q->port)
                        pal_svsm_fail("svsm.peer: an ip:* entry overlaps another peer's ip:port", i);
                }
            }
            g_pal_svsm_npeers = (unsigned)np;

            /* [[svsm.inbound]]: the ports this vault may be reached on from
             * outside, through the network service (notes/net/INBOUND-TCP.md).
             *
             *   [[svsm.inbound]]
             *   port    = 8080      # or "*": any port the application binds
             *   max     = 256       # open inbound connections on it, at most
             *   backlog = 64        # offers not yet accepted, at most
             *   shared  = true      # optional, default false: share the port with
             *                       # other vaults that ask the same - the network
             *                       # service spreads its connections over them,
             *                       # if the host exposed it as shared (/share)
             *
             * Measured, so a verifier sees every port the vault answers on.
             * Without [svsm.net] speaking mvnet there is nobody to ask. */
            toml_array_t* inb = toml_array_in(manifest_svsm_early, "inbound");
            int ni = inb ? toml_array_nelem(inb) : 0;
            if (ni > PAL_SVSM_MAX_INBOUND)
                pal_svsm_fail("svsm.inbound has more than 16 entries", ni);
            if (ni && !g_pal_svsm_net_protocol)
                pal_svsm_fail("svsm.inbound needs [svsm.net] with protocol = \"mvnet\"", ni);
            for (int i = 0; i < ni; i++) {
                toml_table_t* t = toml_table_at(inb, i);
                if (!t)
                    pal_svsm_fail("svsm.inbound holds something that is not a table", i);
                struct pal_svsm_inbound* e = &g_pal_svsm_inbound[i];
                char* any = NULL;
                int64_t port = -1;
                if (toml_string_in(t, "port", &any) == 0 && any) {
                    if (strcmp(any, "*"))
                        pal_svsm_fail("svsm.inbound.port is not a port or \"*\"", i);
                    free(any);
                    port = 0;
                } else if (toml_int_in(t, "port", -1, &port) < 0 || port < 1 || port > 65535) {
                    pal_svsm_fail("svsm.inbound.port is not 1..65535 or \"*\"", i);
                }
                int64_t max = 0, backlog = 0;
                if (toml_int_in(t, "max", 0, &max) < 0 || max < 0 || max > 65535)
                    pal_svsm_fail("svsm.inbound.max is not 0..65535", i);
                if (toml_int_in(t, "backlog", 0, &backlog) < 0 || backlog < 0 || backlog > 65535)
                    pal_svsm_fail("svsm.inbound.backlog is not 0..65535", i);
                bool shared = false;
                if (toml_bool_in(t, "shared", false, &shared) < 0)
                    pal_svsm_fail("svsm.inbound.shared is not a boolean", i);
                e->shared  = shared;
                e->port    = (uint16_t)port;
                e->max     = (uint16_t)max;
                e->backlog = (uint16_t)backlog;
                for (int j = 0; j < i; j++)
                    if (g_pal_svsm_inbound[j].port == e->port)
                        pal_svsm_fail("svsm.inbound: two entries for one port", i);
            }
            g_pal_svsm_ninbound = (unsigned)ni;
        }

        /* [svsm.dns]: the resolver this vault uses.
         *
         *   [svsm.dns]
         *   nameserver = "131.159.254.1"
         *
         * A vault resolved no names at all before this, which is why every
         * address in this tree is a literal. Two things were missing: the
         * TRANSPORT, because a channel to the network service could only
         * become a TCP connection and a resolver speaks UDP (fixed in
         * MVNET_PROTO_UDP), and the CONFIGURATION, which is this.
         *
         * Through gramine's own emulated /etc/resolv.conf rather than a
         * file in the runtime image, and not by choice: `etc` is a LibOS
         * pseudo root (libos/src/fs/libos_fs_image.c g_reserved_roots), so
         * an image carrying one is refused outright with "top-level 'etc'
         * is reserved". The emulation reads exactly this struct, so filling
         * it is all that is needed and nothing in the LibOS changes.
         *
         * MEASURED, which is the honest place for it: a vault that resolves
         * names trusts whoever answers, so which resolver that is belongs
         * in the manifest a verifier reads - not in an environment variable
         * and not in something the host can choose per run. It grants
         * nothing on its own: the query still leaves through the service
         * [svsm.net] names, and a vault without that resolves nothing.
         */
        toml_table_t* dnst = toml_table_in(manifest_svsm_early, "dns");
        if (dnst) {
            char* ns = NULL;
            if (toml_string_in(dnst, "nameserver", &ns) != 0 || !ns)
                pal_svsm_fail("svsm.dns needs a nameserver", 0);
            /* Dotted quad, parsed here rather than trusting a number: the
             * manifest is text and this is the one field in it that has to
             * be an address. */
            unsigned o[4] = {0, 0, 0, 0};
            int oi = 0;
            bool digit = false;
            for (const char* c = ns; ; c++) {
                if (*c >= '0' && *c <= '9') {
                    o[oi] = o[oi] * 10 + (unsigned)(*c - '0');
                    if (o[oi] > 255)
                        pal_svsm_fail("svsm.dns.nameserver: octet over 255", oi);
                    digit = true;
                } else if (*c == '.' || *c == '\0') {
                    if (!digit)
                        pal_svsm_fail("svsm.dns.nameserver is not a dotted quad", oi);
                    digit = false;
                    if (*c == '\0')
                        break;
                    if (++oi > 3)
                        pal_svsm_fail("svsm.dns.nameserver has too many octets", oi);
                } else {
                    pal_svsm_fail("svsm.dns.nameserver is not a dotted quad", (int)*c);
                }
            }
            if (oi != 3)
                pal_svsm_fail("svsm.dns.nameserver needs four octets", oi);
            free(ns);

            /* Host order with the first octet in the high byte: that is how
             * provide_etc_resolv_conf takes it apart again
             * (libos/src/fs/etc/fs.c). */
            g_pal_public_state.dns_host.nsaddr_list[0].is_ipv6 = false;
            g_pal_public_state.dns_host.nsaddr_list[0].ipv4 =
                (o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3];
            g_pal_public_state.dns_host.nsaddr_list_count = 1;
            /* Without this the LibOS does not mount /etc/resolv.conf at all
             * (mount_etcfs returns 0 early), and getaddrinfo fails as if
             * the name did not exist. */
            g_pal_public_state.extra_runtime_domain_names_conf = true;
        }

        /* [svsm.pipes]: pipes that survive a fork.
         *
         *   [svsm.pipes]
         *   shared = true
         *
         * A pipe in a vault is a pair of rings in ordinary memory, which is
         * right for exactly as long as a vault is one process. A fork makes
         * it two: copy-on-write gives parent and child a ring each, so
         * nothing written in one is visible in the other and no close in one
         * is visible either - which is how `subprocess` hangs for ever on an
         * error pipe that cannot report that exec succeeded.
         *
         * With this, pairs live in a region the monitor shares with this
         * vault's descendants instead of copying. MEASURED, because it is
         * two things a verifier should be able to see: memory reachable by
         * every descendant this vault forks, and one of the monitor's
         * VM-wide regions spent. A vault that never forks should not declare
         * it and pays nothing if it does not.
         */
        toml_table_t* pipes = toml_table_in(manifest_svsm_early, "pipes");
        if (pipes) {
            bool shared = false;
            if (toml_bool_in(pipes, "shared", /*default=*/false, &shared) < 0)
                pal_svsm_fail("svsm.pipes.shared must be a boolean", 0);
            g_pal_svsm_pipes_shared = shared;
        }

        toml_table_t* ep = toml_table_in(manifest_svsm_early, "endpoint");
        if (ep) {
            char* id = NULL;
            if (toml_string_in(ep, "id", &id) != 0 || !id)
                pal_svsm_fail("svsm.endpoint needs an id", 0);
            uint64_t packed = 0;
            for (size_t i = 0; i < 8 && id[i]; i++)
                packed |= (uint64_t)(unsigned char)id[i] << (i * 8);
            if (!packed)
                pal_svsm_fail("svsm.endpoint.id is empty", 0);
            memcpy(policy_record + 0x24, &packed, 8);
            free(id);

            uint8_t dir = 3;
            char* direction = NULL;
            if (toml_string_in(ep, "direction", &direction) == 0 && direction) {
                if (!strcmp(direction, "in")) dir = 1;
                else if (!strcmp(direction, "out")) dir = 2;
                else if (!strcmp(direction, "both")) dir = 3;
                else pal_svsm_fail("svsm.endpoint.direction is not in, out or both", 0);
                free(direction);
            }
            policy_record[0x3C] = dir;

            /* in = { slot, depth } and out = { slot, depth }: the message
             * size and how many may be in flight, fixed here so a requester
             * cannot ask for a bigger ring than the service sized. */
            const char* which[2] = { "in", "out" };
            for (int i = 0; i < 2; i++) {
                toml_table_t* ring = toml_table_in(ep, which[i]);
                if (!ring) {
                    if (dir & (i == 0 ? 1 : 2))
                        pal_svsm_fail("svsm.endpoint names a direction without its ring", 0);
                    continue;
                }
                int64_t slot = 0, depth = 0;
                toml_int_in(ring, "slot", 0, &slot);
                toml_int_in(ring, "depth", 0, &depth);
                if (slot <= 0 || depth <= 0)
                    pal_svsm_fail("svsm.endpoint ring needs slot and depth", 0);
                uint32_t s32 = (uint32_t)slot, d32 = (uint32_t)depth;
                memcpy(policy_record + 0x2C + i * 8, &s32, 4);
                memcpy(policy_record + 0x30 + i * 8, &d32, 4);
            }

            int64_t max_channels = 64;
            toml_int_in(ep, "max_channels", 64, &max_channels);
            /* 1..65535 (PLATFORM-LIMITS.md rev. 2): the policy may only LOWER
             * what the vault's free IPC windows allow. */
            if (max_channels <= 0 || max_channels > 0xFFFF)
                pal_svsm_fail("svsm.endpoint.max_channels is out of range", 0);
            uint16_t mc = (uint16_t)max_channels;
            memcpy(policy_record + 0x3E, &mc, 2);

            bool guest_visible = false;
            toml_bool_in(ep, "guest_visible", false, &guest_visible);
            policy_record[0x3D] = guest_visible ? 1 : 0;
            wanted = true;
        }

        toml_array_t* accepts = toml_array_in(manifest_svsm_early, "accept");
        int n_accepts = accepts ? toml_array_nelem(accepts) : 0;
        if (n_accepts > 8)
            pal_svsm_fail("svsm.accept has more than eight rules", 0);
        for (int i = 0; i < n_accepts; i++) {
            toml_table_t* a = toml_table_at(accepts, i);
            if (!a)
                pal_svsm_fail("svsm.accept holds something that is not a rule", 0);
            uint8_t* rec = policy_record + 0x44 + (size_t)i * 0x68;
            bool any = false, same = false;
            toml_bool_in(a, "any", false, &any);
            toml_bool_in(a, "same", false, &same);
            char* who = NULL;
            char* pin = NULL;
            toml_string_in(a, "name", &who);
            toml_string_in(a, "pin", &pin);
            if (any) {
                rec[0] = 2;
            } else if (same) {
                rec[0] = 3;
            } else if (pin) {
                /* "<field>:<128 hex>", the field being one the monitor
                 * measured: init (the PAL), manifest, libos, runtime or
                 * function. */
                const char* colon = strchr(pin, ':');
                if (!colon || strlen(colon + 1) != 128)
                    pal_svsm_fail("svsm.accept.pin is not <field>:<128 hex>", 0);
                size_t flen = (size_t)(colon - pin);
                static const char* fields[] = { "init", "manifest", "libos", "runtime", "function" };
                rec[1] = 0;
                for (uint8_t f = 0; f < 5; f++)
                    if (flen == strlen(fields[f]) && !memcmp(pin, fields[f], flen))
                        rec[1] = f + 1;
                if (!rec[1])
                    pal_svsm_fail("svsm.accept.pin names no measured field", 0);
                for (int b = 0; b < 64; b++) {
                    uint8_t byte = 0;
                    for (int half = 0; half < 2; half++) {
                        char c = colon[1 + b * 2 + half];
                        uint8_t v = 0;
                        if (c >= '0' && c <= '9') v = (uint8_t)(c - '0');
                        else if (c >= 'a' && c <= 'f') v = (uint8_t)(c - 'a' + 10);
                        else if (c >= 'A' && c <= 'F') v = (uint8_t)(c - 'A' + 10);
                        else pal_svsm_fail("svsm.accept.pin is not hex", 0);
                        byte = (uint8_t)((byte << 4) | v);
                    }
                    rec[40 + b] = byte;
                }
                rec[0] = 4;
            } else if (who) {
                size_t n = strlen(who);
                if (n > 32)
                    pal_svsm_fail("svsm.accept.name is longer than 32 bytes", 0);
                memcpy(rec + 8, who, n);
                rec[0] = 1;
            } else {
                pal_svsm_fail("svsm.accept rule says nothing", 0);
            }
            free(who);
            free(pin);

            /* Which levels a requester may run at. Absent: 0, 1 and 3 -
             * never 2, the guest's own, which the endpoint must make
             * guest_visible to admit at all. */
            toml_array_t* levels = toml_array_in(a, "levels");
            if (levels) {
                uint8_t mask = 0;
                for (int l = 0; l < toml_array_nelem(levels); l++) {
                    toml_datum_t d = toml_int_at(levels, l);
                    if (!d.ok || d.u.i < 0 || d.u.i > 3)
                        pal_svsm_fail("svsm.accept.levels holds a level that is not 0..3", 0);
                    mask |= (uint8_t)(1u << d.u.i);
                }
                rec[2] = mask;
            }

            int64_t max = 0;
            toml_int_in(a, "max", 0, &max);
            if (max < 0 || max > 0xFFFF)
                pal_svsm_fail("svsm.accept.max is out of range", 0);
            uint16_t m16 = (uint16_t)max;
            memcpy(rec + 4, &m16, 2);
            wanted = true;
        }
        policy_record[0x40] = (uint8_t)n_accepts;
        /* [svsm] region_quota: the regions this vault may hold as a
         * requester (record 0x42, u16; 0 = the monitor's default, 1024;
         * PLATFORM-LIMITS.md rev. 2 §2). */
        {
            int64_t rq = 0;
            if (toml_int_in(manifest_svsm_early, "region_quota", 0, &rq) < 0 || rq < 0 || rq > 0xFFFF)
                pal_svsm_fail("svsm.region_quota is not an integer 0..65535", 0);
            if (rq) {
                uint16_t rq16 = (uint16_t)rq;
                memcpy(policy_record + 0x42, &rq16, 2);
                wanted = true;
            }
        }

        if (wanted) {
            int64_t sealed = pal_svsm_channel_policy(policy_record,
                                                     0x44 + (uint64_t)n_accepts * 0x68);
            if (sealed != 0)
                pal_svsm_fail("the monitor refused this vault's channel policy", sealed);
        }
    }

    /* A device, and memory it can reach - in that order, and only when the
     * manifest names both.
     *
     * The order is not cosmetic: the monitor refuses a window to a vault
     * that owns no device, so the device has to be claimed first. And the
     * pairing is a manifest rule, because that is where it can be seen
     * before anything runs: a window is host-readable by construction, so
     * asking for one without a device is a hole in this vault's
     * confidentiality with nothing on the other side of it. It is also not
     * the way to reach another vault - that is a channel, which is private
     * between the two of them.
     *
     * Absent keys = neither, which is every vault that is not a driver. */
    /* Presence is the manifest's own answer (toml_raw_in), not a default
     * value read back: an explicit index = 0 with an address is both; an
     * explicit index = -1 is out of range, not "absent"; a device or a BAR
     * with no vendor, or a vendor with no device, names nothing, and is
     * refused rather than ignored or defaulted. */
    int64_t window_pages = 0, mmio_vendor = 0, mmio_device = 0, mmio_bar = 0, mmio_index = 0;
    int64_t mmio_bdf = -1;
    toml_table_t* manifest_svsm = toml_table_in(g_pal_public_state.manifest_root, "svsm");
    /* Present = any value at all: a scalar (toml_raw_in), an array or a
     * table. toml_raw_in alone is NULL for the last two, so
     * `device_mmio_bdf = [0x28]` read as ABSENT and was granted the first
     * match. Present but not a scalar is refused below (and a scalar that
     * is not an integer by toml_int_in). */
#define MV_HAS(key) (manifest_svsm && (toml_raw_in(manifest_svsm, key) != NULL || \
                                       toml_array_in(manifest_svsm, key) != NULL || \
                                       toml_table_in(manifest_svsm, key) != NULL))
#define MV_SCALAR(key) (toml_raw_in(manifest_svsm, key) != NULL)
    int has_vendor = MV_HAS("device_mmio_vendor"), has_device = MV_HAS("device_mmio_device");
    int has_bar = MV_HAS("device_mmio_bar"), has_index = MV_HAS("device_mmio_index");
    int has_bdf = MV_HAS("device_mmio_bdf"), has_window = MV_HAS("device_window_pages");
    if ((has_vendor && !MV_SCALAR("device_mmio_vendor")) ||
        (has_device && !MV_SCALAR("device_mmio_device")) ||
        (has_bar && !MV_SCALAR("device_mmio_bar")) ||
        (has_index && !MV_SCALAR("device_mmio_index")) ||
        (has_bdf && !MV_SCALAR("device_mmio_bdf")) ||
        (has_window && !MV_SCALAR("device_window_pages")))
        pal_svsm_fail("svsm.device_window_pages and svsm.device_mmio_* must be "
                      "integers", 0);
#undef MV_SCALAR
#undef MV_HAS
    if (manifest_svsm) {
        /* Each read is checked: a key of the wrong type (device_mmio_bdf =
         * "00:05.0") would otherwise leave its default, and the vault would
         * be given the FIRST match - another NIC than its manifest meant. */
        int bad = 0;
        bad |= toml_int_in(manifest_svsm, "device_window_pages", 0, &window_pages);
        bad |= toml_int_in(manifest_svsm, "device_mmio_vendor", 0, &mmio_vendor);
        bad |= toml_int_in(manifest_svsm, "device_mmio_device", 0, &mmio_device);
        /* Which BAR the registers are in. Zero unless the manifest says
         * otherwise, which is right for everything that keeps them where
         * they have always been - and wrong for modern virtio, which is
         * why this is a manifest key rather than an assumption. */
        bad |= toml_int_in(manifest_svsm, "device_mmio_bar", 0, &mmio_bar);
        /* WHICH of several identical functions - a virtio-net-pci per vault,
         * or a NIC's VFs: the n-th `vendor:device` in bus order (0 = the
         * first, what every manifest got before), or one named by address,
         * bus << 8 | device << 3 | function. The monitor checks the identity
         * and still allows one holder per function. Measured with the rest
         * of the manifest. */
        bad |= toml_int_in(manifest_svsm, "device_mmio_index", 0, &mmio_index);
        bad |= toml_int_in(manifest_svsm, "device_mmio_bdf", -1, &mmio_bdf);
        if (bad < 0)
            pal_svsm_fail("svsm.device_window_pages and svsm.device_mmio_* must be "
                          "integers", 0);
    }
    if ((has_index && (mmio_index < 0 || mmio_index > 255)) ||
        (has_bdf && (mmio_bdf < 0 || mmio_bdf > 0xFFFF)))
        pal_svsm_fail("svsm.device_mmio_index must be 0..255 and svsm.device_mmio_bdf "
                      "a 16-bit bus:device.function", 0);
    /* Every value in range BEFORE it is masked into the call: 0x18086
     * would otherwise be granted as 8086, 0x10000 would become vendor 0 -
     * "no device", silently - and BAR 260 would be BAR 4. An explicit
     * vendor 0 is not "no device" either: it is out of range. */
    if (has_vendor && (mmio_vendor < 1 || mmio_vendor > 0xFFFE))
        pal_svsm_fail("svsm.device_mmio_vendor must be 1..0xFFFE", 0);
    if (has_device && (mmio_device < 0 || mmio_device > 0xFFFF))
        pal_svsm_fail("svsm.device_mmio_device must be 0..0xFFFF", 0);
    if (has_bar && (mmio_bar < 0 || mmio_bar > 5))
        pal_svsm_fail("svsm.device_mmio_bar must be 0..5", 0);
    /* The monitor's cap: more is a window the monitor will refuse, and a
     * manifest that cannot be honoured is refused here, at start. A copy of
     * service::WINDOW_MAX_PAGES (monitor/kernel/src/service/mod.rs) - the
     * two change together. */
#define MV_WINDOW_MAX_PAGES 16384
    if (has_window && (window_pages < 0 || window_pages > MV_WINDOW_MAX_PAGES))
        pal_svsm_fail("svsm.device_window_pages must be 0..16384", 0);
    /* The index and the address are two ways to say which; both is a
     * manifest that means two things. And any device key without a vendor
     * names nothing. */
    if (has_index && has_bdf)
        pal_svsm_fail("svsm.device_mmio_index and svsm.device_mmio_bdf: give one, "
                      "not both", 0);
    if ((has_index || has_bdf) && !has_vendor)
        pal_svsm_fail("svsm.device_mmio_index or svsm.device_mmio_bdf without "
                      "svsm.device_mmio_vendor", 0);
    if ((has_device || has_bar) && !has_vendor)
        pal_svsm_fail("svsm.device_mmio_device or svsm.device_mmio_bar without "
                      "svsm.device_mmio_vendor", 0);
    /* And the other way: a vendor names no device on its own - device id 0
     * is a default, not what the manifest said. */
    if (has_vendor && !has_device)
        pal_svsm_fail("svsm.device_mmio_vendor without svsm.device_mmio_device", 0);
    if (window_pages > 0 && mmio_vendor <= 0) {
        /* A manifest error, and a measured one, so it can only be fixed by
         * changing the manifest - which is the right place for it. Loud,
         * because the monitor would refuse the window anyway and a vault
         * that quietly started without the memory it asked for would fail
         * later and somewhere less obvious. */
        pal_svsm_fail("manifest asks for svsm.device_window_pages without "
                      "svsm.device_mmio_vendor: a window is only reachable by a "
                      "device (or the host)", 0);
    }

    if (mmio_vendor > 0) {
        void* base = NULL;
        size_t size = 0;
        uint64_t phys = 0;
        uint32_t granted = 0;
        pal_svsm_device_mmio(((uint64_t)mmio_vendor & 0xFFFF) |
                             (((uint64_t)mmio_device & 0xFFFF) << 16),
                             (uint8_t)(mmio_bar & 0xFF), (uint8_t)mmio_index,
                             (int32_t)mmio_bdf, &base, &size, &phys, &granted);
        /* Refused: no such device, already held, or not this zygote's to
         * ask for. Fail closed, as an AVX-512 declaration does: a driver
         * that started without the device its measured manifest names would
         * fail later, as something else (owner, 2026-10-19). */
        if (!size)
            pal_svsm_fail("svsm.device_mmio_vendor: the monitor refused the device", 0);
        /* A manifest that says WHICH function must get that one. The monitor
         * reports the function it granted (G5). One that does not cannot be
         * trusted to have granted what was asked: before selection it gave
         * the FIRST match whatever was asked, and between selection and G5 it
         * selected but did not say which - either way this side cannot tell,
         * so it fails closed. And an address must come back as itself. */
        if (mmio_index != 0 || mmio_bdf != -1) {
            if (!(granted & (1u << 31)))
                pal_svsm_fail("svsm.device_mmio_index/_bdf: this monitor does not say which "
                              "function it granted, so it may not select one", 0);
            if (mmio_bdf != -1 && (granted & 0xFFFF) != (uint32_t)mmio_bdf)
                pal_svsm_fail("svsm.device_mmio_bdf: the monitor granted another function "
                              "than the manifest names", 0);
        }
        g_pal_public_state.device_mmio.base = base;   /* always NULL */
        g_pal_public_state.device_mmio.size = size;
        g_pal_public_state.device_mmio.phys = phys;
        g_pal_public_state.device_mmio.io = pal_svsm_device_io;
        g_pal_public_state.device_mmio.cfg = pal_svsm_device_config;
    } else {
        /* No device in the manifest: say so, which seals the zygote's one
         * ask (B1) - nothing after this point, LibOS or app, can take a
         * device the measured manifest does not name. A monitor before B1
         * answers vendor 0 with nothing and changes nothing. */
        void* base = NULL;
        size_t size = 0;
        uint64_t phys = 0;
        uint32_t granted = 0;
        pal_svsm_device_mmio(0, 0, 0, -1, &base, &size, &phys, &granted);
    }

    if (window_pages > 0) {
        void* base = NULL;
        size_t size = 0;
        pal_svsm_device_window((uint64_t)window_pages, &base, &size);
        /* The monitor writes {magic, gpa, size, base} at offset 0. Checking
         * the magic is how this side knows it got a window and not a
         * coincidence, and the second word is the physical address a device
         * descriptor would name - the only way a vault learns one. */
        if (base && size >= 32 && ((volatile uint64_t*)base)[0] == 0x4D56445700000001ULL) {
            g_pal_public_state.device_window.base = base;
            g_pal_public_state.device_window.size = size;
            g_pal_public_state.device_window.gpa  = ((volatile uint64_t*)base)[1];
        } else {
            /* Refused: no window, or not one this side recognises. Loud, for
             * the reason the device is - a driver that started without the
             * memory its measured manifest asked for would fail later, as
             * something else (owner, 2026-10-19). */
            pal_svsm_fail("svsm.device_window_pages: the monitor refused the window", 0);
        }
    }

    // Entering the actual pal_main

    pal_main(instance_id, parent_process, first_thread, NULL, NULL, NULL);
}
