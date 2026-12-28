"""
Graphviz graphs of the firewall rules (per gateway) and of the zone flows.

Graphs are rendered directly to PDF (vector, searchable text). Raster mode (PNG placed on
an A4 page) is an option and the fallback when the local Graphviz build has no PDF output.
"""

import html
import logging
import os
import subprocess
import textwrap
from collections import OrderedDict

from graphviz import Digraph

from pyfrc2g.config import ANY_VALUE, DISABLED_LABEL, FLOATING_RULES_LABELS, UNKNOWN_LABEL
from pyfrc2g.model.rules import interface_part, is_true
from pyfrc2g.utils import format_alias_label, normalize_ports, safe_filename

LABEL_WRAP_WIDTH = 40
ZONE_EDGE_MAX_LINES = 6
ORDERED_PER_PAGE = 40
ORDERED_COLUMNS = ("#", "Action", "Source", "Service", "Destination", "Comment", "Note")
ORDERED_WRAP = 40
ORDERED_MAX_LINES = 3
ANY_NAMES = {"", "any", "*", "0.0.0.0/0", "::/0", ANY_VALUE.lower()}


def ordered_number(cells, index):
    """Rule number of the box at ``index`` (the first line of its first column, without '#')."""
    index = min(max(index, 0), len(cells) - 1)
    return cells[index][0][0][0].lstrip("#")
_RECORD_SPECIAL_CHARS = '\\{}|<>"'

ACTION_COLORS = {"PASS": "#a3f7a3", "BLOCK": "#f7a3a3", "REJECT": "#f7a3a3"}
EDGE_COLORS = {"PASS": "#2e7d32", "BLOCK": "#c62828", "REJECT": "#c62828"}
DISABLED_COLOR = "#ffcc00"
FONT = "Helvetica,Arial,sans-serif"


def _clean_label(s, default=UNKNOWN_LABEL):
    """Return the label without angle brackets, or default if it is empty."""
    if not s:
        return default
    return str(s).replace("<", "").replace(">", "").strip() or default


def _escape_record_text(text):
    """Escape characters that have a special meaning in Graphviz record labels."""
    for ch in _RECORD_SPECIAL_CHARS:
        text = text.replace(ch, "\\" + ch)
    return text


def record_label(fields, width=LABEL_WRAP_WIDTH):
    """
    Build a Graphviz record label from a list of fields.

    Each field is wrapped and escaped independently, so user data (comments, aliases)
    containing '|', '{', '<' cannot break the record layout.
    """
    rendered = []
    for field in fields:
        lines = textwrap.wrap(str(field), width=width) or [""]
        rendered.append(r"\n".join(_escape_record_text(line) for line in lines))
    return " | ".join(rendered)


def _plain_label(lines, width=LABEL_WRAP_WIDTH):
    """Multi-line label for non-record shapes (backslashes escaped, lines joined with \\n)."""
    out = []
    for line in lines:
        # "<" and ">" are removed: a label wrapped in them is an HTML-like label for Graphviz (markup, IMG SRC).
        text = str(line).replace("\\", "\\\\").replace("<", "").replace(">", "")
        out.extend(textwrap.wrap(text, width=width) or [""])
    return r"\n".join(out)


class GraphGenerator:
    """Build and render the rules and zone graphs."""

    def __init__(self, config, raster=False, svg=False):
        """raster: PNG pages instead of vector PDF; svg: SVG files (web application)."""
        self.config = config
        self.raster = raster
        self.svg = svg

    # ------------------------------------------------------------------ rendering

    def _render(self, graph, work_dir):
        """Render a graph to a single-page PDF (or an SVG file) in work_dir and return its path."""
        from pyfrc2g.outputs.pdf import png_to_pdf

        if self.svg:
            graph.format = "svg"
            return graph.render(directory=work_dir, cleanup=True)
        if not self.raster:
            graph.format = "pdf"
            try:
                return graph.render(directory=work_dir, cleanup=True)
            except subprocess.CalledProcessError as e:
                logging.warning(f"Graphviz cannot produce PDF ({e}); falling back to PNG rendering")
                self.raster = True
        graph.format = "png"
        png_path = graph.render(directory=work_dir, cleanup=True)
        return png_to_pdf(png_path, os.path.splitext(png_path)[0] + ".pdf")

    @staticmethod
    def _new_graph(name, title):
        g = Digraph("g", filename=f"{safe_filename(name)}.gv")
        g.attr(fontname=FONT, rankdir="LR")
        g.attr("node", fontname=FONT, fontsize="11")
        g.attr("edge", fontname=FONT, fontsize="9")
        g.attr(label=f"<<b>{html.escape(title)}</b>>", labelloc="t", fontsize="14")
        return g

    # ------------------------------------------------------------------ rules view

    def _build_flows(self, rows, interface_filter=None):
        """Return {gateway: {source: {"nodes": ..., "edges": ...}}} from rule rows."""
        flows_by_gateway = OrderedDict()
        next_id = 0

        def get_node(nodes, key, label, color=None, force_unique=False):
            """Create or retrieve a node (by cluster/source unless force_unique)."""
            nonlocal next_id
            actual_key = f"{key}__{next_id}" if force_unique else key
            if actual_key not in nodes:
                nodes[actual_key] = (f"node{next_id}", color, label)
                next_id += 1
            return nodes[actual_key][0]

        for row in rows:
            floating = is_true(row.get("FLOATING"))
            gateway = "Floating-rules" if floating else (row.get("GATEWAY") or "").strip()

            if interface_filter and interface_part(gateway) != interface_filter:
                continue

            source = (row.get("SOURCE") or "").strip()
            action = (row.get("ACTION") or "").strip().upper()
            protocol = (row.get("PROTOCOL") or "").strip() or ANY_VALUE
            ports = normalize_ports(row.get("PORT"), ANY_VALUE)
            destination = (row.get("DESTINATION") or "").strip()
            comment = _clean_label(row.get("COMMENT"), default="")
            disabled = is_true(row.get("DISABLED"))
            rule_number = (row.get("RULE ORDER") or "").strip()

            source_fmt = format_alias_label(source, _clean_label(source))
            destination_fmt = format_alias_label(destination, _clean_label(destination))
            port_fmt = format_alias_label(ports, ports)

            rule_label = f"Rule #{rule_number}" if rule_number else "Automatic rule"
            if comment:
                destination_fields = [rule_label, destination_fmt, comment]
            else:
                destination_fields = [rule_label, "VLAN", destination_fmt]
            if disabled:
                destination_fields.append(DISABLED_LABEL)

            sources = flows_by_gateway.setdefault(gateway, OrderedDict())
            cluster = sources.setdefault(source, {"nodes": OrderedDict(), "edges": set()})
            nodes = cluster["nodes"]

            n_source = get_node(nodes, f"SOURCE|{source_fmt}", ["SOURCE", source_fmt])
            n_gateway = get_node(nodes, f"GATEWAY|{gateway}", ["GATEWAY", _clean_label(gateway)])
            n_action = get_node(nodes, f"ACTION|{action}", ["ACTION", _clean_label(action)],
                                color=ACTION_COLORS.get(action))
            proto_key = f"{protocol}|{action}"
            n_proto = get_node(nodes, proto_key, ["PROTOCOL", protocol])
            port_key = f"{ports}|{proto_key}"
            n_port = get_node(nodes, port_key, ["PORT", port_fmt])

            is_floating = any(label in gateway for label in FLOATING_RULES_LABELS)
            n_destination = get_node(
                nodes, "|".join(destination_fields), destination_fields,
                force_unique=not is_floating,
                color=DISABLED_COLOR if disabled else None,
            )

            cluster["edges"].update([
                (n_source, n_gateway), (n_gateway, n_action), (n_action, n_proto),
                (n_proto, n_port), (n_port, n_destination),
            ])
        return flows_by_gateway

    def render_rule_graphs(self, rows, work_dir, interface_filter=None):
        """Render one rules graph per gateway and return a list of (bookmark title, path) tuples."""
        os.makedirs(work_dir, exist_ok=True)
        pages = []
        for gateway, sources in self._build_flows(rows, interface_filter).items():
            title = _clean_label(gateway, default="Gateway")
            g = self._new_graph(f"rules_{gateway}", f"GATEWAY : {title}")
            g.attr("node", shape="record")
            g.attr(color="#8888ff")
            for index, (source, cluster) in enumerate(sources.items()):
                with g.subgraph(name=f"cluster_{index}") as sg:
                    sg.attr(label=f"SOURCE : {source}", style="dashed", color="#aaaaaa")
                    for nid, color, fields in cluster["nodes"].values():
                        style = {"style": "filled", "fillcolor": color} if color else {}
                        sg.node(nid, label=record_label(fields), **style)
                    for src, dst in sorted(cluster["edges"]):
                        sg.edge(src, dst)
            path = self._render(g, work_dir)
            pages.append((title, path))
            logging.info(f"✓ Graph generated: {title}")
        return pages

    # ------------------------------------------------------------------ ordered view

    def render_ordered_graphs(self, rows, work_dir, title, per_page=ORDERED_PER_PAGE):
        """
        Render the rules exactly in the firewall's order, from the top down, as one table per page.

        Unlike the rules view (grouped by source, which merges the rules that share a source), nothing is
        merged or reordered here: the first rule of the firewall is at the top, the first match wins. Long
        lists are split in pages of ``per_page`` rules, with the column titles repeated and a "continued"
        line at each break. The catch-all rule (any destination, any service) is flagged and the end of the list
        is marked. Return a list of (bookmark title, path).
        """
        if not rows:
            return []
        os.makedirs(work_dir, exist_ok=True)
        per_page = max(1, int(per_page))
        ordered = sorted(enumerate(rows), key=lambda item: (item[1].get("_SEQ", item[0]), item[0]))
        ordered = [row for _, row in ordered]
        cells = [self._ordered_cells(row) for row in ordered]
        columns = len(ORDERED_COLUMNS)
        # Every column has the width of its widest line over the whole list, so the pages line up.
        widths = [max(max(len(line) for line in texts[i]) for texts, _ in cells) for i in range(columns)]
        widths = [max(width, len(name)) for width, name in zip(widths, ORDERED_COLUMNS)]
        pages = []
        total = (len(ordered) + per_page - 1) // per_page
        span = f'COLSPAN="{columns}"'
        for page_no in range(total):
            start = page_no * per_page
            chunk = cells[start:start + per_page]
            last_page = page_no == total - 1
            suffix = f" ({page_no + 1}/{total})" if total > 1 else ""
            g = Digraph("g", filename=f"{safe_filename(f'ordered_{title}_{page_no}')}.gv")
            g.attr(fontname=FONT, rankdir="TB")
            g.attr(label=f"<<b>{html.escape(f'{title} - rules in order{suffix}')}</b>>", labelloc="t", fontsize="14")
            g.attr("node", fontname=FONT, fontsize="11", shape="plain")

            def td(text, i, color, bold=False, align="LEFT"):
                lines = "<BR ALIGN=\"%s\"/>" % align
                body = lines.join(html.escape(line) for line in text) if isinstance(text, list) else html.escape(text)
                body = f"<B>{body}</B>" if bold else body
                return (f'<TD WIDTH="{max(14, int(widths[i] * 6.4) + 12)}" ALIGN="{align}" BGCOLOR="{color}">'
                        f'{body}</TD>')

            rows_html = []
            if page_no:
                rows_html.append(f'<TR><TD {span} BGCOLOR="#f5f5f5"><I>continued from the previous page '
                                 f'(after rule #{ordered_number(cells, start - 1)})</I></TD></TR>')
            rows_html.append("<TR>" + "".join(
                td(name, i, "#cfd8dc", bold=True, align="CENTER" if i == 0 else "LEFT")
                for i, name in enumerate(ORDERED_COLUMNS)) + "</TR>")
            for texts, color in chunk:
                rows_html.append("<TR>" + "".join(
                    td(texts[i], i, color, bold=i in (0, 1), align="RIGHT" if i == 0 else "LEFT")
                    for i in range(columns)) + "</TR>")
            if last_page:
                rows_html.append(f'<TR><TD {span} BGCOLOR="#cfd8dc"><B>End of the rule list '
                                 f'({len(ordered)} rule(s))</B></TD></TR>')
            else:
                rows_html.append(f'<TR><TD {span} BGCOLOR="#f5f5f5"><I>continued on the next page '
                                 f'(from rule #{ordered_number(cells, start + per_page)})</I></TD></TR>')
            g.node("rules", label='<<TABLE BORDER="0" CELLBORDER="1" CELLSPACING="0" CELLPADDING="4">'
                                  + "".join(rows_html) + "</TABLE>>")
            pages.append((f"Rules in order{suffix}", self._render(g, work_dir)))
        logging.info(f"✓ Ordered graph generated: {title} ({len(ordered)} rules, {total} page(s))")
        return pages

    @staticmethod
    def _ordered_cells(row):
        """([lines of each column], background colour) of one rule in the ordered view."""
        action = (row.get("ACTION") or "").strip().upper()
        number = (row.get("RULE ORDER") or "").strip()
        protocol = (row.get("PROTOCOL") or "").strip() or ANY_VALUE
        ports = normalize_ports(row.get("PORT"), ANY_VALUE)
        source = format_alias_label((row.get("SOURCE") or "").strip(), _clean_label(row.get("SOURCE")))
        destination = format_alias_label((row.get("DESTINATION") or "").strip(), _clean_label(row.get("DESTINATION")))
        disabled = is_true(row.get("DISABLED"))
        everything = all(str(value).strip().lower() in ANY_NAMES for value in ((row.get("DESTINATION") or ""), ports))
        notes = [DISABLED_LABEL] if disabled else []
        if everything and protocol.lower().split()[-1] in ANY_NAMES:
            notes.append("Catch-all rule")
        texts = [f"#{number}" if number else "auto", action or "?", source, f"{protocol} {ports}".strip(),
                 destination, _clean_label(row.get("COMMENT"), default=""), " - ".join(notes)]
        columns = []
        for text in texts:
            lines = textwrap.wrap(str(text), width=ORDERED_WRAP) or [""]
            if len(lines) > ORDERED_MAX_LINES:
                lines = [*lines[:ORDERED_MAX_LINES - 1], textwrap.shorten(" ".join(lines[ORDERED_MAX_LINES - 1:]),
                                                                          ORDERED_WRAP, placeholder="...")]
            columns.append(lines)
        return columns, DISABLED_COLOR if disabled else ACTION_COLORS.get(action, "#ffffff")

    # ------------------------------------------------------------------ zones view

    def render_zone_graph(self, rows, work_dir, title):
        """
        Render the network-centric view: one node per source/destination, one edge per
        (source, destination, action, disabled) aggregating interfaces, protocols and ports.

        Return (bookmark title, path), or None if there are no rules.
        """
        if not rows:
            return None
        os.makedirs(work_dir, exist_ok=True)
        nodes = OrderedDict()
        edges = OrderedDict()
        for row in rows:
            src = (row.get("SOURCE") or ANY_VALUE).strip()
            dst = (row.get("DESTINATION") or ANY_VALUE).strip()
            action = (row.get("ACTION") or "").strip().upper()
            disabled = is_true(row.get("DISABLED"))
            for endpoint in (src, dst):
                nodes.setdefault(endpoint, f"z{len(nodes)}")
            iface = "Floating" if is_true(row.get("FLOATING")) else \
                interface_part((row.get("GATEWAY") or "").strip())
            service = f"{(row.get('PROTOCOL') or ANY_VALUE).strip()} " \
                      f"{normalize_ports(row.get('PORT'), ANY_VALUE)}"
            edges.setdefault((src, dst, action, disabled), OrderedDict())[f"{iface}: {service}"] = None

        g = self._new_graph("zones", title)
        g.attr(nodesep="0.3", ranksep="1.2")
        g.attr("node", shape="box", style="rounded,filled", fillcolor="#eef2f7", color="#7a8899")
        for name, nid in nodes.items():
            g.node(nid, label=_plain_label([format_alias_label(name, name)]))
        for (src, dst, action, disabled), services in edges.items():
            lines = list(services)
            if len(lines) > ZONE_EDGE_MAX_LINES:
                lines = [*lines[:ZONE_EDGE_MAX_LINES], f"+{len(services) - ZONE_EDGE_MAX_LINES} more"]
            if disabled:
                lines.append("(disabled)")
            attrs = {"color": EDGE_COLORS.get(action, "#607d8b"), "fontcolor": "#37474f"}
            if disabled:
                attrs.update(style="dashed", color="#9e9e9e")
            g.edge(nodes[src], nodes[dst], label=_plain_label([f"{action}", *lines], width=60),
                   **attrs)
        path = self._render(g, work_dir)
        logging.info(f"✓ Zone graph generated ({len(nodes)} zones, {len(edges)} flows)")
        return title, path
