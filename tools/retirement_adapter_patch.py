"""Build the read-only, root-side WSS retirement preview capability.

Only the explicitly selected pure policy functions are embedded in the
reviewed host adapter. At runtime the root service never imports HUB code
from the writable application/data directory.
"""
import ast
from pathlib import Path

POLICY_FILE = Path(__file__).resolve().parents[1] / "docker/hub/belt_runtime.py"
METHOD_ANCHOR = "    def secure_catalog(self, request):\n"
DISPATCH_ANCHOR = '''        if op == "xray.preview":
            return self.xray_preview(request)
'''
POLICY_ANCHOR = "class Adapter:\n"
HEALTH_ANCHOR = '            return {"ok": True, "adapter": "host-control-v1"}\n'
HEALTH_PREVIEW = ('            return {"ok": True, "adapter": "host-control-v1",\n'
                  '                    "wss_retirement_preview": True}\n')
POLICY_FUNCTIONS = ("verify_unassigned_reverse", "wss_retirement_candidate")
PREVIEW_METHOD = '''    def xray_retirement_preview(self, request):
        """Derive and core-test exactly one removal from the full root config."""
        require(set(request) == {"op", "router_id", "expected_sha256"},
                "unexpected retirement preview arguments")
        original = CONFIG.read_bytes()
        require(len(original) < MAX_REQUEST - 4096, "Xray config exceeds limit")
        expected = request.get("expected_sha256")
        require(isinstance(expected, str) and expected == sha(original),
                "Xray config changed since retirement was planned")
        try:
            def unique_object(pairs):
                result = dict(pairs)
                if len(result) != len(pairs):
                    raise ValueError("duplicate JSON key")
                return result

            def invalid_constant(value):
                raise ValueError("invalid JSON constant")

            current = json.loads(original, object_pairs_hook=unique_object,
                                 parse_constant=invalid_constant)
            candidate, owned = wss_retirement_candidate(current, request.get("router_id"))
            data = (json.dumps(candidate, ensure_ascii=False, separators=(",", ":"),
                               allow_nan=False) + "\\n").encode()
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
            # Neither credentials nor raw configuration may leave the root boundary.
            raise Rejected("Xray retirement policy rejected the requested reverse pair") from None
        require(len(data) < MAX_REQUEST - 4096, "Xray retirement candidate exceeds limit")
        fd, temp = tempfile.mkstemp(prefix=".ro-retirement-preview-", suffix=".json",
                                    dir=CONFIG.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
            validate_candidate_with_container(Path(temp))
        finally:
            Path(temp).unlink(missing_ok=True)
        require(CONFIG.read_bytes() == original,
                "host Xray config changed while retirement preview was running")
        return {"ok": True, "validated": True, "router_id": owned["id"],
                "expected_sha256": expected, "candidate_sha256": sha(data),
                "luci_port": owned["entry_port"], "ssh_port": owned["ssh_entry_port"],
                "restart_performed": False, "apply_performed": False,
                "xray_config_unchanged": True}

'''


def embed_preview(source):
    """The caller must first verify the host adapter's pinned baseline bytes."""
    policy = POLICY_FILE.read_text(encoding="utf-8")
    syntax = ast.parse(policy)
    selected = []
    for name in POLICY_FUNCTIONS:
        functions = [node for node in syntax.body
                     if isinstance(node, ast.FunctionDef) and node.name == name]
        if len(functions) != 1 or functions[0].decorator_list:
            raise ValueError("Unexpected shared retirement policy structure")
        selected.append(ast.get_source_segment(policy, functions[0]))
    # No import from shared HUB code at root-service runtime.
    embedded = ('INGRESS_TAGS = {"ws": "owrt-remote-wss"}\n\n' +
                "\n\n\n".join(selected) + "\n\n\n")
    for anchor, replacement in (
        (POLICY_ANCHOR, embedded + POLICY_ANCHOR),
        (METHOD_ANCHOR, PREVIEW_METHOD + METHOD_ANCHOR),
        (HEALTH_ANCHOR, HEALTH_PREVIEW),
        (DISPATCH_ANCHOR, DISPATCH_ANCHOR +
         '        if op == "xray.retirement.preview":\n'
         '            return self.xray_retirement_preview(request)\n'),
    ):
        anchor_bytes = anchor.encode()
        if source.count(anchor_bytes) != 1:
            raise ValueError("Host Adapter retirement anchor differs")
        source = source.replace(anchor_bytes, replacement.encode())
    compile(source, "host_adapter.py", "exec")
    return source
