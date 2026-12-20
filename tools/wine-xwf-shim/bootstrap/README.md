# Shim bootstrap (embedded managed helper)

`Bootstrap.cs` is the source of the tiny managed assembly embedded as
bytes (`BOOTSTRAP_DLL`) in `../src/clr.rs`. It runs in the plugin's
default AppDomain via `ICLRRuntimeHost::ExecuteInDefaultAppDomain` and:

- sets `AppDomainSetup.ApplicationName` on the real setup object when
  Wine Mono leaves it empty (see the module doc in `../src/clr.rs`),
- registers delegates for the plugin's `XT_*` exports and invokes them
  under try/catch, so a managed exception escaping an entry is
  forwarded through `XWF_OutputMessage` instead of aborting the shim
  process at Mono's native-to-managed boundary.

Return codes are documented at the top of `Bootstrap.cs`
(`FixApplicationName`: 0 ok, 2 registration failed, 3 name not set,
4 exception; `Invoke`: entry result, -1000 threw, -1001 unavailable).

## Regenerating the embedded blob

```sh
sh bootstrap/regen.sh   # compiles Bootstrap.cs and rewrites src/clr.rs
../build.sh             # rebuild the shim
```

`regen.sh` uses a native `csc`/`mcs` when present, else the .NET
Framework `csc.exe` under Wine (`WINE_CSC` overrides the path). Never
edit the byte array in `src/clr.rs` by hand; edit `Bootstrap.cs` and
regenerate.
