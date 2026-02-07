# go-warbird

pure go implementation of microsofts warbird runtime code decryption and execution framework

uses ntquerysysteminformation with systemcodeflowtransition to invoke warbird heapexecutecall from userland

maps a signed dll section from knowndlls via ntopensection and ntmapviewofsection instead of loadlibrary so theres no loader callbacks no peb entry and no dllmain execution

shellcode is encrypted with the warbird feistel64 cipher and written into the mapped signed memory region then decrypted and executed on the kernel heap through the warbird dispatch

## how it works

- builds a heapexecutecallargument struct with feistel64 key and round data
- encrypts shellcode with the warbird feistel cipher
- opens a knowndlls section handle and maps it into the process
- overwrites the mapped view with the struct and encrypted payload
- calls ntquerysysteminformation to trigger warbird decryption and execution

## dependencies

- [go-wincall](https://github.com/carved4/go-wincall) for indirect syscalls and api hashing

## notes

- warbird heapexecutecall only executes on the first invocation per process
- payload is limited to 64kb due to warbird internal constraints
- the kernel validates that the argument pointer resides in memory backed by a windows signed image at signing level 12
- mapping from knowndlls satisfies this check without touching the loader