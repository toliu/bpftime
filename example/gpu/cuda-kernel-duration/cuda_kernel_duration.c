// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2020 Facebook */
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <stdint.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <unistd.h>
#include <stdlib.h>
#include "./.output/cuda_probe.skel.h"
#include <inttypes.h>
#include <errno.h>
#include <string.h>
#define warn(...) fprintf(stderr, __VA_ARGS__)

typedef struct {
	uint64_t enter;
	uint64_t exit;
} event_t;

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
			   va_list args)
{
	return vfprintf(stderr, format, args);
}

static volatile bool exiting = false;

static void sig_handler(int sig)
{
	exiting = true;
}

static int print_stat(struct cuda_probe_bpf *obj)
{
	struct timespec ts = {};
	uint64_t now = 0;
	const uint64_t second = 1000000000ULL;
	const uint64_t timeout = second * 2;
	if (timespec_get(&ts, TIME_UTC) == TIME_UTC)
		now = (uint64_t)ts.tv_sec * second + (uint64_t)ts.tv_nsec;

	int fd = bpf_map__fd(obj->maps.event_map);
	uint64_t key = 0, next_key = 0;
	event_t evt = {};

	uint64_t to_delete_keys[1024];
	int to_delete_count = 0;

	errno = 0;
	while (bpf_map_get_next_key(fd, key ? &key : NULL, &next_key) == 0) {
		if (bpf_map_lookup_elem(fd, &next_key, &evt) == 0) {
			if (evt.exit != 0 && now > evt.exit &&
			    now - evt.exit >= timeout &&
			    to_delete_count <
				    (int)(sizeof(to_delete_keys) /
					  sizeof(to_delete_keys[0]))) {
				to_delete_keys[to_delete_count++] = next_key;

				printf("call_id(%lu), enter(%lu), exit(%lu), duration(%luus)\n",
				       next_key, evt.enter, evt.exit,
				       evt.exit - evt.enter);
			}
		} else {
			warn("bpf_map_lookup_elem failed for key=%" PRIu64
			     ": %s\n",
			     next_key, strerror(errno));
		}
		key = next_key;
	}
	if (!key && errno != 0 && errno != ENOENT) {
		warn("bpf_map_get_next_key failed: %s\n", strerror(errno));
		return -1;
	}

	for (int i = 0; i < to_delete_count; i++) {
		if (bpf_map_delete_elem(fd, &to_delete_keys[i]) != 0) {
			warn("bpf_map_delete_elem failed for key=%" PRIu64
			     ": %s\n",
			     to_delete_keys[i], strerror(errno));
		}
	}
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	struct cuda_probe_bpf *skel;
	int err;

	/* Set up libbpf errors and debug info callback */
	libbpf_set_print(libbpf_print_fn);

	/* Cleaner handling of Ctrl-C */
	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	/* Load and verify BPF application */
	skel = cuda_probe_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open and load BPF skeleton\n");
		return 1;
	}

	/* Load & verify BPF programs */
	err = cuda_probe_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Failed to load and verify BPF skeleton\n");
		goto cleanup;
	}
	err = cuda_probe_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF skeleton\n");
		goto cleanup;
	}
	while (!exiting) {
		sleep(1);
		print_stat(skel);
	}
cleanup:
	/* Clean up */
	cuda_probe_bpf__destroy(skel);

	return err < 0 ? -err : 0;
}
