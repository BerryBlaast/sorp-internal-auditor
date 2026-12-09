"""Validate the impacket API surface that Phase 2 enumeration relies on.

Each check is independent — a failure in one does not mask the others.
Run with: pytest tests/test_impacket_surface.py -v -s
"""
import importlib.metadata


def _pkg_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "NOT INSTALLED"


def test_impacket_surface(capsys):
    results: dict[str, bool] = {}

    # ---- version via package metadata (NOT module attribute) ----
    ver = _pkg_version("impacket")
    print(f"\nimpacket version (metadata): {ver}")
    results["import impacket"] = False
    try:
        import impacket  # noqa: F401
        results["import impacket"] = True
    except ImportError as e:
        print(f"  import impacket -> FAIL: {e}")

    # ---- Q2: share SD (srvs) ----
    results["srvs.hNetrShareGetInfo"] = False
    try:
        from impacket.dcerpc.v5 import srvs
        if hasattr(srvs, "hNetrShareGetInfo"):
            results["srvs.hNetrShareGetInfo"] = True
        else:
            print(f"  srvs attrs starting with hNetr*: "
                  f"{[a for a in dir(srvs) if a.startswith('hNetr')]}")
    except ImportError as e:
        print(f"  from impacket.dcerpc.v5 import srvs -> FAIL: {e}")

    # ---- Q2: NTFS SD ----
    results["SMBConnection.getFileSecurity|queryInfo"] = False
    try:
        from impacket.smbconnection import SMBConnection
        found = [a for a in ("getFileSecurity", "queryInfo") if hasattr(SMBConnection, a)]
        if found:
            results["SMBConnection.getFileSecurity|queryInfo"] = True
            print(f"  SMBConnection SD methods present: {found}")
        else:
            print(f"  SMBConnection: neither getFileSecurity nor queryInfo present")
            print(f"  SMBConnection members (filtered): "
                  f"{[a for a in dir(SMBConnection) if 'ecur' in a.lower() or 'query' in a.lower()]}")
    except ImportError as e:
        print(f"  from impacket.smbconnection import SMBConnection -> FAIL: {e}")

    # ---- Q4: printer (rprn) ----
    results["rprn.hRpcOpenPrinter|RpcOpenPrinter"] = False
    try:
        from impacket.dcerpc.v5 import rprn
        found = [a for a in ("hRpcOpenPrinter", "RpcOpenPrinter") if hasattr(rprn, a)]
        if found:
            results["rprn.hRpcOpenPrinter|RpcOpenPrinter"] = True
            print(f"  rprn open methods present: {found}")
        else:
            print(f"  rprn: neither hRpcOpenPrinter nor RpcOpenPrinter present")
    except ImportError as e:
        print(f"  from impacket.dcerpc.v5 import rprn -> FAIL: {e}")

    # ---- Q3: SAMR fallback ----
    results["samr.hSamrConnect|SamrConnect"] = False
    try:
        from impacket.dcerpc.v5 import samr
        found = [a for a in ("hSamrConnect", "SamrConnect") if hasattr(samr, a)]
        if found:
            results["samr.hSamrConnect|SamrConnect"] = True
            print(f"  samr connect methods present: {found}")
        else:
            print(f"  samr: neither hSamrConnect nor SamrConnect present")
    except ImportError as e:
        print(f"  from impacket.dcerpc.v5 import samr -> FAIL: {e}")

    # ---- report ----
    print("\n--- SURFACE SUMMARY ---")
    for k, v in results.items():
        print(f"  {'PASS' if v else 'FAIL'}  {k}")

    failed = [k for k, v in results.items() if not v]
    assert not failed, f"surface checks failed: {failed}"

