#define BPF_NO_GLOBAL_DATA
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

typedef struct {
	u64 enter, exit;
} event_t;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, u64);
	__type(value, event_t);
} event_map SEC(".maps");

static const void (*ebpf_puts)(const char *) = (void *)501;
static const u64 (*bpf_get_globaltimer)(void) = (void *)502;
static const u64 (*bpf_get_block_idx)(u64 *x, u64 *y, u64 *z) = (void *)503;
static const u64 (*bpf_get_block_dim)(u64 *x, u64 *y, u64 *z) = (void *)504;
static const u64 (*bpf_get_thread_idx)(u64 *x, u64 *y, u64 *z) = (void *)505;
static const u64 (*bpf_get_call_id)(void) = (void *)513;

SEC("kprobe/all")
int cuda__probe()
{
	event_t evt = {};
	evt.enter = bpf_get_globaltimer();
	u64 call_id = bpf_get_call_id();
	bpf_map_update_elem(&event_map, &call_id, &evt, BPF_NOEXIST);
	return 0;
}

SEC("kretprobe/all")
int cuda__retprobe()
{
	u64 call_id = bpf_get_call_id();
	event_t *evt = bpf_map_lookup_elem(&event_map, &call_id);
	if (evt)
		evt->exit = bpf_get_globaltimer();
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
