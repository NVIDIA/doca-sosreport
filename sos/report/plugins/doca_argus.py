# Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES.
# This file is part of the sos project: https://github.com/sosreport/sos
#
# This copyrighted material is made available to anyone wishing to use,
# modify, copy, or redistribute it subject to the terms and conditions of
# version 2 of the GNU General Public License.
#
# See the LICENSE file in the source distribution for further information.

import glob

from sos.policies.runtimes.crio import CrioContainerRuntime
from sos.report.plugins import IndependentPlugin, Plugin


class DocaArgus(Plugin, IndependentPlugin):
    """Collect Argus logs, configuration, counters and health probes."""

    short_desc = "DOCA Argus service diagnostics"
    plugin_name = "doca_argus"
    profiles = ("doca",)

    CONTAINER = "doca-argus"
    LOG_DIR = "/var/log/doca_argus"
    containers = (CONTAINER,)
    files = (LOG_DIR,)

    def _get_container_runtime(self, runtime=None):
        if runtime is not None:
            return super()._get_container_runtime(runtime)

        # Prefer the SOS default on a tie, without changing other plugins.
        choice = getattr(self.commons["cmdlineopts"], "container_runtime",
                         "auto").lower()
        names = ("default", "docker", "crio") if choice == "auto" else [choice]
        for name in names:
            candidate = self.policy.runtimes.get(name)
            if candidate and candidate.container_exists(self.CONTAINER):
                return candidate
        return None

    def setup(self):
        # The DPU retains the logs and startup snapshot when the pod is down.
        prefix = f"{self.LOG_DIR}/doca_argus"
        self.add_copy_spec(f"{prefix}_wrapper.log")

        # Give the server and each worker their own SOS log size budget.
        limit = self.get_option("log_size")
        for path in glob.iglob(self.path_join(f"{prefix}_*_dev.log")):
            log = self.strip_sysroot(path)
            if not self._is_skipped_path(log):
                self.add_copy_spec(glob.escape(log), sizelimit=limit)

        # Honor exclusions before SOS prefixes the path with a sysroot.
        snapshot = f"{self.LOG_DIR}/config_snapshot.tar"
        if not self._is_skipped_path(snapshot):
            self.add_copy_spec(snapshot)

        # CRI matches names by regex prefix; Docker uses a literal name.
        container = self.CONTAINER
        if isinstance(self._get_container_runtime(), CrioContainerRuntime):
            container += "$"

        self.add_cmd_output("cat /opt/mellanox/doca/services/argus/VERSION",
                            container=container, suggest_filename="version",
                            timeout=5)
        self.add_cmd_output("argusctl get", container=container, timeout=15,
                            suggest_filename="argusctl_get")
        self._collect_health(container)

    def _collect_health(self, container):
        # Use the default probe address and timeout from argusctl top.
        for probe in ("startupz", "readyz", "livez"):
            self.add_cmd_output(
                "curl -q -sS -i --max-time 2 --noproxy 127.0.0.1 "
                f"http://127.0.0.1:8099/{probe}",
                container=container, suggest_filename=probe, timeout=5)
