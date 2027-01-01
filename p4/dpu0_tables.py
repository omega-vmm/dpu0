"""A P4 program's tables, on dpu0's: which of the chip's lookups each takes,
for dpu0-p4c, and the entries that are put in them, for dpu0-p4ctl.

A frame has three lookups (model/switch/switch.rs): in the flow table, a
ternary one, in chain 0; in the exact table; and in the flow table again, in
a chain. A P4 table takes one of them, and is told from the others there by
its chain, or by its number and its keyset in the exact table. A table of
exact matches alone is in the exact table if it can be, or else is a ternary
one of whole masks.

An action forwards to a port, drops, or does neither and goes on to the next
table. Then it may set one metadata field of up to 8 bits, if its table is in
the exact table, for the next to match: the state of the lookup after. A
frame that no action has forwarded or dropped goes to the CPU port, the slow
path, which v1model has no word for.

One that forwards may rewrite headers too: whole bytes of them, to a parameter,
a constant or other such bytes, or a byte by adding a constant. The chip does
it by an edit (model/switch/edit.rs), which the entry has, of headers whose start
the parser marks. A P4's update_checksum of an IPv4 header is by what the edit
changes, so that a checksum wrong before is wrong after. A write from a header
that a frame has not is not done. A frame is taken to have the header it starts
with, whole, as every Ethernet frame does."""

KEY_VPORT, KEY_CHAIN, KEY_STATE = 0, 17, 18
FORWARD, DROP, CT, EXACT, NEXT = 0, 1, 2, 3, 4
KEYSETS = 4
# No table: a lookup there has none, and goes on or to the CPU port.
VOID_NUMBER, VOID_CHAIN = 0xFFFF, 0xFF
VALID = "$valid$"

# An edit: its writes, its data's bytes, the layers of a frame, and its
# command's length after the edit's number (model/switch/wire/edit.rs).
EDIT_OPS, EDIT_DATA, LAYERS = 4, 24, 4
EDIT_LEN = 4 + 4 * EDIT_OPS + EDIT_DATA
OP_COPY, OP_ADD = 1, 2
NO_EDIT = bytes(EDIT_LEN)


class Error(Exception):
    pass


def constant(p):
    while isinstance(p, dict):
        p = p["value"]
    return p if isinstance(p, int) else int(p, 16)


def evaluate(e, field):
    """BMv2 expression `e`, by `field` of a header's and a field's name."""
    kind, v = e["type"], e["value"]
    if kind == "expression":
        if "op" not in v:
            return evaluate(v, field)
        left = evaluate(v["left"], field) if v.get("left") else 0
        right = evaluate(v["right"], field)
        ops = {
            "+": lambda: left + right, "-": lambda: left - right, "*": lambda: left * right,
            "&": lambda: left & right, "|": lambda: left | right, "^": lambda: left ^ right,
            "<<": lambda: left << right, ">>": lambda: left >> right,
        }
        if v["op"] in ops:
            return ops[v["op"]]()
    if kind == "hexstr":
        return int(v, 16)
    if kind == "field":
        return field(*v)
    raise Error(f"an expression of {v.get('op', kind) if isinstance(v, dict) else kind}")


def fields_of(e):
    """The fields that a BMv2 expression reads."""
    if isinstance(e, dict):
        if e.get("type") == "field":
            return [tuple(e["value"])]
        return [f for v in e.values() for f in fields_of(v)]
    return []


def rewritten(bmv2, headers):
    """Those of `headers` that the ingress's actions write, or write from."""
    actions = {a["id"]: a for a in bmv2["actions"]}
    out = []
    for pipe in bmv2["pipelines"]:
        for t in pipe["tables"] if pipe["name"] == "ingress" else []:
            default = t.get("default_entry")
            for i in [*t["action_ids"], *([default["action_id"]] if default else [])]:
                assigns = [p["parameters"] for p in actions[i]["primitives"] if p["op"] == "assign"]
                # One that writes no header needs none's start.
                if not any(to["value"][0] in headers for to, _ in assigns):
                    continue
                for h, _ in [f for args in assigns for f in fields_of({"args": args[0]}) + fields_of(args[1])]:
                    if h in headers and h not in out:
                        out.append(h)
    return out


def summed(bmv2, bits):
    """The headers whose IPv4 checksum the P4 updates, each its field."""
    out = {}
    calculations = {c["name"]: c for c in bmv2["calculations"]}
    for c in bmv2["checksums"]:
        if not c.get("update"):
            continue  # verified, which only sets checksum_error
        header, field = c["target"]
        by = calculations[c["calculation"]]
        fixed = [["field", [header, f]] for f in bits.get(header, {}) if f != field]
        inputs = [[i["type"], i["value"]] for i in by["input"]]
        # Then a varbit's, the options, which no action writes.
        rest = inputs[len(fixed):]
        when = c.get("if_cond")
        while isinstance(when, dict) and when.get("type") == "expression":
            when = when["value"]
        if isinstance(when, dict) and when.get("op") == "d2b":
            when = when["right"]
        always = when is None or when.get("value") in (True, [header, VALID])
        if (by["algo"] != "csum16" or bits.get(header, {}).get(field) != (80, 16)
                or inputs[:len(fixed)] != fixed or not always
                or len(rest) > 1 or rest and rest[0][1][0] in bits and bits[rest[0][1][0]]):
            raise Error(f"the checksum {header}.{field} is updated by other than its IPv4 header")
        out[header] = field
    return out


class Tables:
    """The plan of the ingress of `bmv2`, whose parser is `program`: it puts a
    frame's fields in the key by its layout, and marks its layers."""

    def __init__(self, bmv2, program, exact_bytes):
        self.exact_bytes = exact_bytes
        self.layout = {name: place for name, *place in program.layout}
        self.layers, self.bits = program.layers, program.bits
        self.sums = summed(bmv2, self.bits)
        for header in self.sums:
            if header in self.layers and program.odd:
                raise Error(f"{header}'s checksum: headers of odd length may be before it")
        (pipe,) = [p for p in bmv2["pipelines"] if p["name"] == "ingress"]
        self.tables = {t["name"]: t for t in pipe["tables"]}
        self.conditions = {c["name"] for c in pipe["conditionals"]}
        self.actions = {a["id"]: a for a in bmv2["actions"]}
        self.scalars = {
            f[0]: f[1]
            for h in bmv2["headers"] if h["name"] == "scalars"
            for t in bmv2["header_types"] if t["name"] == h["header_type"]
            for f in t["fields"]
        }
        # Metadata that an action works out is its own, not a table's.
        self.own = {
            p["parameters"][0]["value"][1]
            for a in bmv2["actions"] for p in a["primitives"]
            if p["op"] == "assign" and p["parameters"][0]["value"][0] == "scalars"
            and p["parameters"][1]["type"] in ("field", "expression")
        }
        self.state = None  # the metadata field that the exact table sets
        self.keysets = [None]  # the first is a connection's
        self.static = []  # rules of the program's own, each after all others
        self.info = {}
        first = pipe["init_table"]
        if first is None:
            return
        self.slot = {}
        self.assign(first, 0, [])
        self.number = {}
        for name in self.slot:
            if self.slot[name] == 1:
                self.number[name] = len(self.number) + 1
        self.chain = {first: 0} if self.slot[first] == 0 else {}
        for name in self.slot:
            if self.slot[name] == 2:
                self.chain[name] = len(self.chain) + 1
        # The chain that a frame goes on to from each in the exact table.
        self.after = {n: self.after_exact(n) for n in self.number}
        for name in self.number:
            self.keyset(name)
        for name in self.slot:
            self.describe(name)
        if self.slot[first] == 1:
            self.static.append(self.rule_bytes(self.to(first), {}, 0))

    # Which lookup each takes.

    def kind(self, name):
        kinds = {k["match_type"] for k in self.tables[name]["key"]}
        if kinds - {"exact", "ternary", "lpm"}:
            raise Error(f"{name} has a {min(kinds - {'exact', 'ternary', 'lpm'})} match")
        return "exact" if kinds == {"exact"} else "ternary"

    def assign(self, name, least, path):
        if name in self.conditions:
            raise Error("an if other than of what a table's action or hit was")
        if name in path:
            raise Error(f"{name} is applied after itself")
        t = self.tables[name]
        if t["type"] != "simple":
            raise Error(f"{name} is of an action profile or selector")
        if t.get("entries"):
            raise Error(f"{name} has const entries")
        slot = 1 if self.kind(name) == "exact" and least <= 1 else 0 if least == 0 else 2
        if least > 2:
            raise Error(f"{name} is the fourth table of a frame's, or has no lookup left: "
                        "the chip's are a ternary, an exact and a ternary")
        slot = max(slot, self.slot.get(name, 0))
        if self.slot.get(name) == slot:
            return
        self.slot[name] = slot
        for to in {n for _, n in self.outcomes(name)} - {None}:
            self.assign(to, slot + 1, [*path, name])

    def then(self, name, action, miss=False):
        """The table after `name`, by its action, an entry's or a miss's."""
        by = self.tables[name]["next_tables"]
        if self.ends(action):
            return None
        return by["__MISS__" if miss else "__HIT__"] if "__HIT__" in by else by[action["name"]]

    def default(self, name):
        e = self.tables[name].get("default_entry")
        if e is None:
            return {"name": "NoAction", "primitives": [], "runtime_data": []}, []
        return self.actions[e["action_id"]], [int(d, 16) for d in e["action_data"]]

    def outcomes(self, name):
        """Each action of `name`'s, and what is after it."""
        out = [(self.actions[i], self.then(name, self.actions[i]))
               for i in self.tables[name]["action_ids"]]
        action, _ = self.default(name)
        return [*out, (action, self.then(name, action, True))]

    # What an action does.

    @staticmethod
    def ends(action):
        return any(p["op"] == "exit" for p in action["primitives"])

    def does(self, name, action, to):
        """An action's: FORWARD or DROP, or NEXT, and that of its parameters,
        by number, or the constant that it takes."""
        does, writes = (NEXT, None), None
        for p in action["primitives"]:
            args = p["parameters"]
            if p["op"] == "exit":
                continue
            if p["op"] == "mark_to_drop":
                does = (DROP, None)
                continue
            if p["op"] != "assign":
                raise Error(f"{action['name']} does {p['op']}, which the chip does not")
            header, field = args[0]["value"]
            if header in self.bits:
                writes = f"{header}.{field}"
                continue
            if header == "scalars" and field in self.own:
                continue
            if args[1]["type"] == "runtime_data":
                value = {"param": args[1]["value"]}
            elif args[1]["type"] == "hexstr":
                value = {"const": constant(args[1])}
            else:
                raise Error(f"{action['name']} works out {field}")
            if (header, field) == ("standard_metadata", "egress_spec"):
                does = (FORWARD, value)
            elif header == "scalars":
                if self.slot.get(name) != 1:
                    raise Error(f"{action['name']} of {name} sets {field}: only a table in the "
                                "exact table has metadata to pass on")
                if self.state not in (None, field) or self.scalars[field] > 8:
                    raise Error(f"{action['name']} sets {field}: the chip passes on one field of "
                                "metadata, of 8 bits at most")
                if does[0] == NEXT and does[1] is not None:
                    raise Error(f"{action['name']} sets {field} twice")
                self.state = field
                if does[0] == NEXT:
                    does = (NEXT, value)
            else:
                raise Error(f"{action['name']} sets {header}.{field}, which the chip has not")
        if writes and does[0] == NEXT:
            raise Error(f"{action['name']} rewrites {writes} and does not forward: the chip "
                        "rewrites a frame only as it forwards it")
        if does[0] != NEXT and to is not None:
            raise Error(f"{action['name']} of {name} forwards or drops, and then {to} is applied: "
                        "have it exit, or apply that by a switch of the action")
        return does

    def works_out(self, action, arg, now):
        """What `arg` is, once fields have been written as `now` has them: a
        parameter, a constant, a field as the frame came, or one and a
        constant added."""
        if arg["type"] == "runtime_data":
            return ("param", arg["value"])
        if arg["type"] == "hexstr":
            return ("const", constant(arg))
        reads = set(fields_of({"": arg}))
        for f in reads:
            if f not in now and f[0] not in self.bits:
                raise Error(f"{action['name']} reads {'.'.join(f)}, which it has not set")
        if arg["type"] == "field":
            f = tuple(arg["value"])
            return now.get(f, ("copy", f))
        if len(reads) == 1:
            (f,) = reads
            was = now.get(f, ("copy", f))
            if was[0] == "copy" and self.bits[was[1][0]].get(was[1][1], (0, 0))[1] == 8:
                at = [evaluate(arg, lambda *_: v) & 0xFF for v in range(256)]
                if all((v + at[0]) & 0xFF == a for v, a in enumerate(at)):
                    return ("add", was[1], at[0])
        raise Error(f"{action['name']} works out more than a byte and a constant added")

    def edit(self, action, kind):
        """The edit that `action`, which does `kind`, has done: the layer of
        the checksum to make up, its ops, and its data, each a byte or a
        parameter and how far down it the byte is. None if it is none."""
        if kind != FORWARD:
            return None
        now = {}
        for p in action["primitives"]:
            args = p["parameters"]
            if p["op"] == "assign" and args[0]["value"][0] in (*self.bits, "scalars"):
                now[tuple(args[0]["value"])] = self.works_out(action, args[1], now)
        writes = []
        for (header, field), value in now.items():
            if header not in self.bits:
                continue
            for h, f in [(header, field), *([value[1]] if value[0] in ("copy", "add") else [])]:
                at, width = self.bits[h].get(f, (1, 1))
                if at % 8 or width % 8:
                    raise Error(f"{action['name']} rewrites by {h}.{f}, which is not whole bytes")
                if h not in self.layers:
                    raise Error(f"{action['name']} rewrites by {h}, which is not parsed")
            if value[0] == "add" and value[1] != (header, field):
                raise Error(f"{action['name']} adds to {'.'.join(value[1])} for another field")
            if self.sums.get(header) == field:
                raise Error(f"{action['name']} writes {header}.{field}, a checksum that is updated")
            at, width = self.bits[header][field]
            writes.append((self.layers[header], at // 8, width // 8, value))
        if not writes:
            return None
        ops, data = [], []
        for layer, at, n, value in sorted(writes, key=lambda w: w[:2]):
            last = ops[-1] if ops else [None] * 4
            if value[0] == "copy":
                h, f = value[1]
                how, src = OP_COPY | layer << 4 | self.layers[h] << 6, self.bits[h][f][0] // 8
            else:
                how, src = layer << 4 | (OP_ADD if value[0] == "add" else 0), len(data)
                shifts = range(8 * n - 8, -1, -8)
                if value[0] == "param":
                    data += [{"param": value[1], "shift": s} for s in shifts]
                else:
                    data += [value[-1] >> s & 0xFF for s in shifts]
            if last[0] == how and last[1] + last[2] == at and last[3] + last[2] == src:
                last[2] += n
            else:
                ops.append([how, at, n, src])
        if len(ops) > EDIT_OPS or len(data) > EDIT_DATA:
            raise Error(f"{action['name']} rewrites {len(ops)} runs of bytes and {len(data)} bytes, "
                        f"past an edit's {EDIT_OPS} and {EDIT_DATA}")
        layers = {self.layers[h] for h in self.sums if h in self.layers}
        layers &= {layer for layer, *_ in writes}
        if len(layers) > 1:
            raise Error(f"{action['name']} rewrites two headers whose checksums are updated")
        return {"sum": layers.pop() if layers else None, "ops": ops, "data": data}

    # Where each goes on to.

    def after_exact(self, name):
        """The chain of what goes on from `name`: that of the one table after
        it, or one of its own, of its default alone or nothing."""
        tos = set()
        for i in self.tables[name]["action_ids"]:
            action = self.actions[i]
            to = self.then(name, action)
            if self.does(name, action, to)[0] == NEXT:
                tos.add(to)
        action, data = self.default(name)
        to = self.then(name, action, True)
        kind, value = self.does(name, action, to)
        if kind == NEXT:
            if value is not None and self.value(value, data):
                raise Error(f"{name}'s default action sets {self.state} to other than 0")
            tos.add(to)
        elif tos - {None}:
            raise Error(f"{name}'s default action forwards or drops, and an entry's goes on")
        if len(tos) > 1:
            raise Error(f"{name} has more than one table after it")
        if tos - {None}:
            return self.chain[tos.pop()]
        if kind == NEXT:
            return VOID_CHAIN
        # State zero is a miss's; an entry that does nothing has another.
        chain = 1 + max([0, *self.chain.values()])
        self.chain[name] = chain
        head = self.head(name, action, data, kind, value, None)
        self.static.append(self.rule_bytes(
            head, {KEY_CHAIN: chain, KEY_STATE: 0}, None, edit_bytes(self.edit(action, kind), data)))
        return chain

    @staticmethod
    def value(value, data):
        return value["const"] if "const" in value else data[value["param"]]

    def to(self, name):
        """The head of a rule that goes on to table `name`, or to none."""
        if name is None:
            number, keyset, chain = VOID_NUMBER, 0, VOID_CHAIN
        elif self.slot[name] == 1:
            keyset = list(self.number).index(name) + 1
            number, chain = self.number[name], self.after[name]
        else:
            number, keyset, chain = VOID_NUMBER, 0, self.chain[name]
        return [EXACT | keyset << 4, chain, number & 0xFF, number >> 8]

    def head(self, name, action, data, kind, value, to):
        if kind == FORWARD:
            vports = 1 << self.value(value, data)
            return [FORWARD, 0, vports & 0xFF, vports >> 8]
        return [DROP, 0, 0, 0] if kind == DROP else self.to(to)

    @staticmethod
    def rule_bytes(head, match, chain, edit=NO_EDIT):
        """A rule of `head` and `edit`, of the key's bytes `match`, and in
        `chain`."""
        match = dict(match)
        if chain is not None:
            match[KEY_CHAIN] = chain
        return {"head": head, "match": sorted(match.items()), "edit": edit}

    # What each matches.

    def place(self, name, key):
        header, field = key["target"]
        if header == "scalars":
            if field in self.own:
                raise Error(f"{name} matches {field}, which an action works out")
            if self.slot[name] != 2:
                raise Error(f"{name} matches {field}, which nothing has set by then")
            if self.state not in (None, field) or self.scalars[field] > 8:
                raise Error(f"{name} matches {field}, metadata that the chip does not pass on")
            return [KEY_STATE, 8 - self.scalars[field], self.scalars[field]]
        if field == VALID:
            field = "isValid()"
        return self.layout[f"{header}.{field}"]

    def keyset(self, name):
        """The bits of the key that `name`, in the exact table, matches, in the
        key's order."""
        if len(self.keysets) == KEYSETS:
            raise Error(f"{len(self.number)} tables are in the exact table, past {KEYSETS - 1}")
        bits = {}
        for key in self.tables[name]["key"]:
            byte, bit, width = self.place(name, key)
            for i in range(bit, bit + width):
                bits[byte + i // 8] = bits.get(byte + i // 8, 0) | 0x80 >> i % 8
        if len(bits) > self.exact_bytes:
            raise Error(f"{name} matches {len(bits)} bytes, past the exact table's {self.exact_bytes}")
        self.keysets.append(sorted(bits.items()))

    def describe(self, name):
        exact = self.slot[name] == 1
        t = {"kind": "exact" if exact else "ternary"}
        if exact:
            t["number"] = self.number[name]
            picked = [b for b, _ in self.keysets[self.number[name]]]
        else:
            t["chain"] = self.chain[name]
        t["fields"] = []
        for key in self.tables[name]["key"]:
            byte, bit, width = self.place(name, key)
            t["fields"].append({
                "name": key["name"].replace(VALID, "isValid()"),
                "match": key["match_type"],
                "byte": picked.index(byte) if exact else byte,
                "bit": bit,
                "width": width,
            })
        t["actions"] = {}
        for i in self.tables[name]["action_ids"]:
            action = self.actions[i]
            to = self.then(name, action)
            kind, value = self.does(name, action, to)
            a = {"params": [[p["name"], p["bitwidth"]] for p in action["runtime_data"]]}
            a["does"] = {FORWARD: "forward", DROP: "drop", NEXT: "next"}[kind]
            if value is not None:
                a["value"] = value
            if edit := self.edit(action, kind):
                a["edit"] = edit
            if kind == NEXT and not exact:
                a["head"] = self.to(to)
            # With no table after it: where state zero is a miss's alone.
            if kind == NEXT and exact and (value is None or to is None):
                a["value"] = {"const": 0xFF if to is None else 0}
            t["actions"][action["name"]] = a
        self.info[name] = t
        if not exact:
            action, data = self.default(name)
            to = self.then(name, action, True)
            kind, value = self.does(name, action, to)
            if not (kind == NEXT and to is None):
                head = self.head(name, action, data, kind, value, to)
                edit = edit_bytes(self.edit(action, kind), data)
                self.static.append(self.rule_bytes(head, {}, self.chain[name], edit))


# An entry, by what dpu0-p4c has written of its table.


def edit_bytes(edit, params):
    """An edit's command after its number, of an action's `params`."""
    if edit is None:
        return NO_EDIT
    data = [d if isinstance(d, int) else params[d["param"]] >> d["shift"] & 0xFF for d in edit["data"]]
    ops = [b for op in edit["ops"] for b in op]
    has_sum = edit["sum"] is not None
    head = bytes([has_sum, edit["sum"] or 0, 0, 0, *ops]).ljust(4 + 4 * EDIT_OPS, b"\0")
    return (head + bytes(data)).ljust(EDIT_LEN, b"\0")


def number(text):
    """A field's value: a number, or an IPv4, IPv6 or MAC address."""
    if isinstance(text, int):
        return text
    if text.count(".") == 3:
        import ipaddress

        return int(ipaddress.IPv4Address(text))
    if text.count(":") == 5 and "::" not in text and all(len(b) <= 2 for b in text.split(":")):
        return int("".join(b.zfill(2) for b in text.split(":")), 16)
    if ":" in text:
        import ipaddress

        return int(ipaddress.IPv6Address(text))
    return int(text, 0)


def find(names, want, what):
    """The one of `names` that is `want`, or that ends in .`want`."""
    found = [n for n in names if n == want] or [n for n in names if n.endswith(f".{want}")]
    if len(found) != 1:
        raise Error(f"{'no' if not found else 'more than one'} {what} {want}: {', '.join(names)}")
    return found[0]


def entry(tables, table, match, action, params=(), priority=0, ports=8):
    """The entry of `table` that takes frames of `match`, by field: a value,
    a (value, mask), or, of an lpm, a (value, prefix's length). It is its
    kind, its priority, the first of them winning, and the bytes that its
    command has after the entry's number, whose key and mask are of the fields'
    bytes alone: {byte: (value, mask)}; and its edit's, zeros if none."""
    t = tables[find(tables, table, "table")]
    a = t["actions"][find(t["actions"], action, "action")]
    if len(params) != len(a["params"]):
        raise Error(f"{action} takes {len(a['params'])} parameters, not {len(params)}")
    params = [number(p) for p in params]
    for p, (name, width) in zip(params, a["params"]):
        if not 0 <= p < 1 << width:
            raise Error(f"{name} is {width} bits, which {p} is not")

    bits, length = {}, 0
    names = [f["name"] for f in t["fields"]]
    match = {find(names, k, "field"): v for k, v in match.items()}
    for f in t["fields"]:
        whole = (1 << f["width"]) - 1
        given = match.get(f["name"])
        if given is None:
            if f["match"] == "exact":
                raise Error(f"{f['name']} is an exact match, and is not given")
            continue
        value, mask = given if isinstance(given, tuple) else (given, None)
        value = number(value)
        if mask is None:
            mask = whole
            length += f["width"] if f["match"] == "lpm" else 0
        elif f["match"] == "lpm":
            if not 0 <= int(mask) <= f["width"]:
                raise Error(f"a prefix of {mask} bits of {f['name']}'s {f['width']}")
            length += int(mask)
            mask = whole >> int(mask) ^ whole
        elif f["match"] == "exact":
            raise Error(f"{f['name']} is an exact match, and takes no mask")
        else:
            mask = number(mask)
        if not 0 <= value <= whole or not 0 <= mask <= whole:
            raise Error(f"{f['name']} is {f['width']} bits")
        for i in range(f["width"]):
            at = f["bit"] + f["width"] - 1 - i
            byte, one = f["byte"] + at // 8, 0x80 >> at % 8
            v, m = bits.get(byte, (0, 0))
            if mask >> i & 1:
                bits[byte] = (v | (one if value >> i & 1 else 0), m | one)

    edit = edit_bytes(a.get("edit"), params)
    value = a.get("value", {"const": 0})
    value = value["const"] if "const" in value else params[value["param"]]
    if a["does"] == "forward":
        if value >= ports:
            raise Error(f"port {value} is past the last, {ports - 1}")
        value = 1 << value
    if t["kind"] == "exact":
        does = {"forward": FORWARD, "drop": DROP, "next": NEXT}[a["does"]]
        head = [does, 0 if does == DROP else value, t["number"] & 0xFF, t["number"] >> 8]
        return "exact", 0, head, bits, edit
    bits[KEY_CHAIN] = (t["chain"], 0xFF)
    head = {"forward": [FORWARD, 0, value & 0xFF, value >> 8], "drop": [DROP, 0, 0, 0]}
    # P4's greatest priority is first; of an lpm's alone, the longest prefix.
    kinds = {f["match"] for f in t["fields"]}
    if "lpm" in kinds and "ternary" not in kinds:
        priority = length
    return "ternary", (1 << 30) - priority, head.get(a["does"]) or a["head"], bits, edit
