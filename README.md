# libpfctl

## Test requirements

The tests require FreeBSD with PF and `libpfctl` installed, Rust and Cargo, and Clang libraries for `bindgen`.

Install the required FreeBSD package:

```sh
pkg install libpfctl llvm21
```

If Clang libraries are not discovered automatically, set:

```sh
export LIBCLANG_PATH=/usr/local/llvm21/lib
```

Load PF if it is not already built into the kernel or loaded:

```sh
echo 'pf_enable="YES"' >/etc/rc.conf.d/pf
echo 'pflog_enable="YES"' >/etc/rc.conf.d/pflog
echo 'pass in all' >/etc/pf.conf
echo 'pass out all' >>/etc/pf.conf
service pf start
```

The safe operation tests require root and create a temporary VNET jail. They modify only that jail's PF configuration and remove the jail afterward. Run them in a disposable VM rather than on a production host.

Run all tests with:

```sh
libpfctl/bin/test.sh
```

The script uses `mdo` for privilege escalation and `/tmp/libpfctl-target` as its Cargo target directory. Constructor-only tests can run without root:

```sh
cargo test --test constructors
```
