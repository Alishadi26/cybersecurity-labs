"""Regenerates samples/demo.pcap: a synthetic capture for trying out the analyzer."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))
from packet_builder import demo_frames, write_pcap  # noqa: E402

out = Path(__file__).with_name("demo.pcap")
write_pcap(out, demo_frames())
print(f"wrote {out}")
