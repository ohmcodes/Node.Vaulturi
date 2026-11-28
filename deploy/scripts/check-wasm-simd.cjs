// Preflight for building the web client. Vite's import scanner (es-module-lexer) is WebAssembly
// that needs Wasm SIMD, which V8 only enables when the CPU has SSE4.1 (x86) or NEON (ARM), or
// SSSE3 when node runs with --wasm-simd-ssse3-codegen (the Dockerfile passes it).
// Old CPUs and VMs with a generic CPU model (Proxmox/KVM "kvm64"/"qemu64") lack it, and the build
// then dies with "Wasm SIMD unsupported". Fail early with an explanation instead.
// The Vaulturi *server* does not need SIMD at runtime; only this build step does.
'use strict';

// Smallest module with a v128.const instruction.
const probe = new Uint8Array([
  0, 97, 115, 109, 1, 0, 0, 0, // header
  1, 5, 1, 96, 0, 1, 123, // type: () -> v128
  3, 2, 1, 0, // one function
  10, 22, 1, 20, 0, 253, 12, ...new Array(16).fill(0), 11, // body: v128.const 0; end
]);

let ok = false;
try {
  new WebAssembly.Module(probe);
  ok = true;
} catch {
  ok = false;
}

if (!ok) {
  console.error(`
  Cannot build the web client on this machine: the CPU (or the VM's virtual CPU) has no
  WebAssembly SIMD support (x86 needs SSE4.1, or SSSE3 with --wasm-simd-ssse3-codegen).
  Vite needs it at build time.

  Options:
    1. Use the prebuilt image instead of building here (the default compose file does that):
         docker compose pull && docker compose up -d
       (published by .github/workflows/docker.yml to ghcr.io; don't pass --build or
        -f docker-compose.build.yaml)
    2. Build on another machine (your PC) and copy the image:
         docker build -t vaulturi:latest .
         docker save vaulturi:latest | ssh <server> docker load
    3. Proxmox/KVM VM: set the VM's CPU type to "host" (or x86-64-v2 or newer) and reboot it.

  See docs/DEVELOPER.md, "Docker build fails with Wasm SIMD unsupported".
`);
  process.exit(1);
}
console.log('wasm-simd: ok');
