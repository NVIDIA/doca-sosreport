# Copyright (C) 2023 Nvidia Corporation
# Author: Alin Serdean <aserdean@nvidia.com>
#
# This file is part of the sos project: https://github.com/sosreport/sos
#
# Licensed under the GNU General Public License v2.
# See the LICENSE file in the source distribution for details.

import re
import shutil

from sos.report.plugins import Plugin, IndependentPlugin, PluginOpt
from sos.report.mellanox_firmware_suite.tools import FirmwareTools
from sos.report.mellanox_firmware_suite.device_context import DeviceContext
from sos.report.mellanox_firmware_suite.collectors.collector_manager import (
    CollectorManager
)


class MellanoxFirmware(Plugin, IndependentPlugin):
    """
    SOSReport plugin for gathering Mellanox firmware information
    using either MFT (flint) or MSTFlint utilities.
    """

    plugin_timeout = 2160
    plugin_name = "mellanox_firmware"
    short_desc = "Nvidia (Mellanox) firmware tools output"

    MLNX_STRING = "Mellanox Technologies"
    PCI_VENDOR_CMD = "lspci -D -d 15b3:"

    _LONG_PCI_RE = re.compile(
        r"\b([\da-fA-F]{1,4}):([\da-fA-F]{1,2}):"
        r"([\da-fA-F]{1,2})\.([0-7])\b"
    )
    _SHORT_PCI_RE = re.compile(
        r"\b([\da-fA-F]{1,2}):([\da-fA-F]{1,2})\.([0-7])\b"
    )
    _FWCTL_RE = re.compile(r"/dev/fwctl/\S+")
    _MST_RE = re.compile(r"/dev/mst/\S+")

    packages = ("mst", "mstflint")
    profiles = ("hardware", "system")

    option_list = [
        PluginOpt(
            "pcc",
            default=False,
            desc=(
                "Collect PCC-related information"
            ),
        ),
        PluginOpt(
            "cable",
            default=False,
            desc=(
                "Collect cable-related information"
            ),
        ),
        PluginOpt(
            "pci",
            default="",
            val_type=str,
            desc=(
                "space-separated PCI addresses to collect from"
            ),
            long_desc=(
                "Restrict collection to the given Mellanox PCI addresses "
                "instead of every Mellanox device on the system. Each "
                "address must include the domain, as reported by "
                "'lspci -D', e.g. 0000:03:00.0. For example: "
                "-k \"mellanox_firmware.pci=0000:03:00.0 0000:81:00.1\". "
                "Addresses that do not belong to a Mellanox device are "
                "ignored."
            ),
        ),
    ]

    def __init__(self, commons):
        super().__init__(commons=commons)

        self.tool_type = None
        self.device_contexts = []

    def detect_tool(self):
        if shutil.which("flint"):
            return FirmwareTools.MFT_TOOL

        if shutil.which("mstflint"):
            return FirmwareTools.MSTFLINT_TOOL

        return None

    def check_enabled(self):
        try:
            lspci = self.exec_cmd(self.PCI_VENDOR_CMD)

            return (
                lspci.get("status") == 0 and
                self.MLNX_STRING in lspci.get("output", "")
            )

        except Exception:
            return False

    @property
    def timeout(self):
        base_timeout = super().timeout
        device_count = len([d for d in self.device_contexts if d.primary])
        expected_timeout = device_count * 240

        if base_timeout < expected_timeout:
            self._log_warn(
                f"Plugin timeout {base_timeout}s may be too low for "
                f"{device_count} device(s). Expected ~{expected_timeout}s "
                f"(~4 minutes per device)."
            )

        return base_timeout

    def _requested_pci(self):
        """
        Return the PCI addresses given via the 'pci' option.

        An empty set means no restriction was requested, i.e. collect
        from every Mellanox device.
        """
        raw = self.get_option("pci", default="") or ""

        return {item.lower() for item in str(raw).replace(",", " ").split()}

    def _list_mellanox_pci(self):
        """
        Return (pci_addr, is_primary) tuples detected via lspci.

        The first function per physical device (matched by BDF prefix) is
        marked as primary to reduce duplicate device-level work.
        """

        devices = []
        seen_prefixes = set()
        requested = self._requested_pci()
        result = self.exec_cmd(self.PCI_VENDOR_CMD)

        if result.get("status") != 0:
            self._log_warn(
                "Failed to list Mellanox devices; skipping plugin."
            )
            return []

        for line in sorted(result.get("output", "").splitlines()):
            fields = line.split()

            if not fields or "bridge" in line or "DMA" in line:
                continue

            pci_addr = fields[0].lower()

            if not self._LONG_PCI_RE.fullmatch(pci_addr):
                continue

            if requested and pci_addr not in requested:
                continue

            prefix = pci_addr.rsplit(":", 1)[0]
            devices.append((pci_addr, prefix not in seen_prefixes))
            seen_prefixes.add(prefix)

        return devices

    def _parse_device_table(self, output):
        """
        Parse device table from 'mst status -v' or 'mstdevices_info -v'.

        Scans each line after the column header for distinctive regex
        patterns rather than relying on fixed column positions.

        PCI addresses are printed either with a domain (0001:03:00.0)
        or without one (82:00.0).
        The domain must be kept when present, since hosts with one PCI domain
        per card have several cards sharing the same bus:dev.fn.

        Returns dict mapping the normalized PCI address to
        (mst_device, fwctl). Keys are DDDD:BB:DD.F when the table
        includes domains, BB:DD.F otherwise. Values are None when the
        field is not present in the line.
        """

        rows = []
        result = {}
        in_table = False

        for line in output.splitlines():
            if "DEVICE_TYPE" in line and "PCI" in line:
                in_table = True
                continue

            if in_table and line.strip():
                rows.append(line)

        if any(self._LONG_PCI_RE.search(row) for row in rows):
            pci_re = self._LONG_PCI_RE

        else:
            pci_re = self._SHORT_PCI_RE

        for row in rows:
            pci_match = pci_re.search(row)

            if not pci_match:
                continue

            *domain, bus, dev, func = pci_match.groups()
            pci = f"{int(bus, 16):02x}:{int(dev, 16):02x}.{func}"

            if domain:
                pci = f"{int(domain[0], 16):04x}:{pci}"

            mst_match = self._MST_RE.search(row)
            mst = mst_match.group() if mst_match else None

            fwctl_match = self._FWCTL_RE.search(row)
            fwctl = fwctl_match.group() if fwctl_match else None

            result[pci] = (mst, fwctl)

        return result

    def _enrich_from_mst_status(self):
        """
        Run 'mst status -v' and parse MST device / FWCTL paths.

        Works whether the MST PCI module is loaded or not -- when
        unloaded the MST column is 'NA' (parsed as None) but PCI
        and FWCTL are still present.
        """
        result = self.exec_cmd("mst status -v")

        if result.get("status") != 0:
            self._log_warn(
                "mst status failed; using lspci only."
            )
            return {}

        return self._parse_device_table(result.get("output", ""))

    def _enrich_from_mstdevices_info(self):
        """
        Run 'mstdevices_info -v' and parse FWCTL paths.

        Returns empty dict when the command is unavailable (older
        MSTFlint versions), causing detect_devices to fall back
        to lspci-only results.
        """
        result = self.exec_cmd("mstdevices_info -v")

        if result.get("status") != 0:
            self._log_info(
                "mstdevices_info failed; using lspci only."
            )
            return {}

        return self._parse_device_table(result.get("output", ""))

    def detect_devices(self):
        """
        Detect Mellanox devices and enrich with MST / FWCTL paths.

        1. lspci provides canonical PCI addresses and primary marking.
        2. 'mst status -v' or 'mstdevices_info -v' provides MST device
           names and FWCTL paths (when available).
        3. Cross-references by full PCI address when the table includes
           domains, otherwise by bus:dev.fn.
        """
        pci_devices = self._list_mellanox_pci()

        if not pci_devices:
            return []

        enrichment = {}

        if self.tool_type == FirmwareTools.MFT_TOOL:
            enrichment = self._enrich_from_mst_status()

        elif self.tool_type == FirmwareTools.MSTFLINT_TOOL:
            enrichment = self._enrich_from_mstdevices_info()

        results = []

        for pci_addr, is_primary in pci_devices:
            short_pci = pci_addr.split(":", 1)[1]

            mst, fwctl = enrichment.get(
                pci_addr, enrichment.get(short_pci, (None, None))
            )

            results.append((mst, pci_addr, fwctl, is_primary))

        return results

    def setup(self):
        self.tool_type = self.detect_tool()

        if not self.tool_type:
            self._log_warn("No Mellanox tool found. Skipping plugin.")
            return

        devices_info = self.detect_devices()

        if not devices_info:
            self._log_warn("No Mellanox devices found. Skipping plugin.")
            return

        self.device_contexts = []

        for idx, (mst_dev, pci, fwctl, primary) in enumerate(devices_info):
            global_collector = idx == 0

            self.device_contexts.append(DeviceContext(
                pci=pci,
                primary=primary,
                global_collector=global_collector,
                provider=self.tool_type,
                mst_device=mst_dev,
                fwctl=fwctl
            ))

        self._log_info(
            f"Mellanox plugin setup complete. Tool={self.tool_type}, "
            f"Devices={[ctx.effective_device for ctx in self.device_contexts]}"
        )

    def collect(self):
        CollectorManager(self, self.device_contexts).collect_all()
