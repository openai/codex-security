# Docker uses the native architecture when no compatibility ABIs are listed.
del(.archMap, .architectures)
| .syscalls[].names -= ["socketcall"]
