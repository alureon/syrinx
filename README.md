# Syrinx
_syrinx_, from the Greek _σῦριγξ_ (_syringe_)

Syrinx is a dynamic library manual mapper for Windows written in Rust.

It has support for:
* Mapping imports (including imports which use Windows' "API Set" DLLs)
* Thread hijacking
* IAT hooking
* 64-bit

Syrinx currently does not support 32-bit targets and binaries.

Syrinx has support for being used as a library and a command line utility. To
use Syrinx as a library, use the `manual_map` crate which is in the top-level of
this repository. To use it as a command line utility, just compile the top-level
crate in this repository.

