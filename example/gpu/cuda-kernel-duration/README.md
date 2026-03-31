# CUDA Kernel Duration Example

This example is based on [example/gpu/cuda-counter](../cuda-counter/) and demonstrates measuring CUDA kernel execution duration with bpftime eBPF probe/retprobe.

## Files

- `cuda_kernel_duration.ebpf.c`: eBPF probe + retprobe program for CUDA kernel timing
- `cuda_kernel_duration.c`: userspace loader that loads/attaches BPF and prints map stats
- `Makefile`: build script (aligned with `cuda-counter` style)

## Prerequisites

1. CUDA toolkit installed (for running the target CUDA app)
2. Build bpftime with CUDA attach enabled:

```bash
cmake -Bbuild -DBPFTIME_ENABLE_CUDA_ATTACH=1 -DBPFTIME_CUDA_ROOT=/usr/local/cuda .
cmake --build build -j$(nproc)
```

## Build

```bash
make -C example/gpu/cuda-kernel-duration
```

This builds:

- `example/gpu/cuda-kernel-duration/cuda_kernel_duration`
- intermediate artifacts under `example/gpu/cuda-kernel-duration/.output/`

## Run

Start the probe process first:

```bash
BPFTIME_LOG_OUTPUT=console \
LD_PRELOAD=build/runtime/syscall-server/libbpftime-syscall-server.so \
example/gpu/cuda-kernel-duration/cuda_kernel_duration
```

Then, in another terminal, run a CUDA target program (for example the vector-add app from `cuda-counter`):

```bash
BPFTIME_LOG_OUTPUT=console \
LD_PRELOAD=build/runtime/agent/libbpftime-agent.so \
example/gpu/cuda-counter/vec_add
```

## Clean

```bash
make -C example/gpu/cuda-kernel-duration clean
```

## Notes

- The current BPF source filename is `cuda_kernel_duration.ebpf.c`.
- The userspace loader currently includes `./.output/cuda_probe.skel.h`; the Makefile generates this skeleton name for compatibility.
- The generated BPF object is `./.output/cuda_probe.bpf.o`.
