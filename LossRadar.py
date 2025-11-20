import hashlib
import time
import random
from collections import defaultdict
from typing import Dict, List, Tuple, Set, Optional
from dataclasses import dataclass, field
from enum import Enum


# ============================================================================
# CORE DATA STRUCTURES
# ============================================================================

@dataclass
class Packet:
    """
    Represents a network packet with signature fields.
    Signature includes: 5-tuple (104 bits) + IP_ID (16 bits) = 120 bits basic
    Extended: + TCP_SYN (1 bit) + TTL (1 bit) + timestamp (14 bits) = 136 bits
    """
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    ip_id: int
    ttl: int = 64
    tcp_syn: bool = False
    timestamp: float = 0.0
    payload_hash: int = 0
    flow_id: int = 0
    
    def get_signature(self, include_timestamp: bool = True) -> int:
        """
        Generate packet signature as described in Section 3.2.
        Returns a unique integer representing the packet.
        """
        sig_str = f"{self.src_ip}:{self.dst_ip}:{self.src_port}:{self.dst_port}:{self.protocol}:{self.ip_id}"
        
        if include_timestamp:
            ts_us = int((self.timestamp * 1000000) % (2**14))
            sig_str += f":{ts_us}"
        
        sig_str += f":{int(self.tcp_syn)}:{int(self.ttl > 0)}"
        
        return int(hashlib.sha256(sig_str.encode()).hexdigest(), 16)
    
    def get_flow_tuple(self) -> Tuple:
        """Returns the 5-tuple identifying the flow."""
        return (self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol)


class InvertibleBloomFilter:
    """
    Invertible Bloom Filter as described in Section 3.1.
    Uses k hash functions to insert packet signatures.
    Each cell contains xorSum and count.
    """
    
    def __init__(self, num_cells: int, num_hash: int = 3):
        """
        Initialize IBF with given number of cells.
        
        Args:
            num_cells: Number of cells in the filter (n_cell in paper)
            num_hash: Number of hash functions (k=3 in paper)
        """
        self.num_cells = num_cells
        self.num_hash = num_hash
        self.xor_sum = [0] * num_cells
        self.count = [0] * num_cells
        
    def _hash(self, signature: int, hash_index: int) -> int:
        """
        Compute hash function h_i(signature).
        Uses different seeds for each hash function.
        """
        hash_input = f"{signature}:{hash_index}"
        hash_val = int(hashlib.md5(hash_input.encode()).hexdigest(), 16)
        return hash_val % self.num_cells
    
    def insert(self, packet_signature: int):
        """
        Insert a packet signature into the IBF.
        """
        for i in range(self.num_hash):
            cell_idx = self._hash(packet_signature, i)
            self.xor_sum[cell_idx] ^= packet_signature
            self.count[cell_idx] += 1
    
    def remove(self, packet_signature: int):
        """
        Remove a packet signature from the IBF.
        Used during decoding process.
        """
        for i in range(self.num_hash):
            cell_idx = self._hash(packet_signature, i)
            self.xor_sum[cell_idx] ^= packet_signature
            self.count[cell_idx] -= 1
    
    def subtract(self, other: 'InvertibleBloomFilter') -> 'InvertibleBloomFilter':
        """
        Subtract another IBF from this one.
        Used to compare upstream and downstream digests.
        Returns L = UM - DM where only lost packets remain.
        """
        if self.num_cells != other.num_cells:
            raise ValueError("IBF sizes must match for subtraction")
        
        result = InvertibleBloomFilter(self.num_cells, self.num_hash)
        for i in range(self.num_cells):
            result.xor_sum[i] = self.xor_sum[i] ^ other.xor_sum[i]
            result.count[i] = self.count[i] - other.count[i]
        
        return result
    
    def decode(self) -> Tuple[List[int], bool]:
        """
        Decode the IBF to retrieve packet signatures.
        Iteratively finds pure cells (count=1) and removes packets.
        
        Returns:
            (list of decoded signatures, success flag)
            Success is True if all packets decoded, False otherwise.
        """
        decoded = []
        decoded_set = set()
        working_xor = self.xor_sum.copy()
        working_count = self.count.copy()
        
        max_iterations = self.num_cells * 3
        iteration = 0
        consecutive_no_progress = 0
        
        while iteration < max_iterations:
            iteration += 1
            found_pure = False
            
            if all(c == 0 for c in working_count):
                break
            
            for i in range(self.num_cells):
                if abs(working_count[i]) == 1:
                    signature = working_xor[i]
                    
                    if signature in decoded_set:
                        working_count[i] = 0
                        working_xor[i] = 0
                        continue
                    
                    decoded.append(signature)
                    decoded_set.add(signature)
                    
                    sign = 1 if working_count[i] > 0 else -1
                    for j in range(self.num_hash):
                        cell_idx = self._hash(signature, j)
                        working_xor[cell_idx] ^= signature
                        working_count[cell_idx] -= sign
                    
                    found_pure = True
                    consecutive_no_progress = 0
                    break
            
            if not found_pure:
                consecutive_no_progress += 1
                if consecutive_no_progress >= 5:
                    break
        
        success = all(c == 0 for c in working_count)
        return decoded, success

    def get_total_count(self) -> int:
        """Returns total number of packets (may be approximate if collisions)."""
        return sum(abs(c) for c in self.count) // self.num_hash


class TrafficDigest:
    """
    Traffic Digest using IBF to capture packets in a batch.
    Section 3.1 and 3.2 describe the digest structure.
    """
    
    def __init__(self, digest_size: int, num_hash: int = 3):
        """
        Initialize traffic digest.
        
        Args:
            digest_size: Number of cells (proportional to expected losses)
            num_hash: Number of hash functions (k=3 default)
        """
        self.ibf = InvertibleBloomFilter(digest_size, num_hash)
        self.digest_size = digest_size
        self.packet_count = 0
        self.packet_signatures = {}
    
    def insert_packet(self, packet: Packet):
        """Insert a packet into the digest."""
        signature = packet.get_signature()
        self.ibf.insert(signature)
        self.packet_count += 1
        
        self.packet_signatures[signature] = {
            'flow': packet.get_flow_tuple(),
            'ip_id': packet.ip_id,
            'timestamp': packet.timestamp,
            'tcp_syn': packet.tcp_syn,
            'ttl': packet.ttl
        }
    
    def subtract(self, other: 'TrafficDigest') -> 'TrafficDigest':
        result = TrafficDigest(self.digest_size, self.ibf.num_hash)
        result.ibf = self.ibf.subtract(other.ibf)
        
        result.packet_signatures = {}
        result.packet_signatures.update(self.packet_signatures)
        result.packet_signatures.update(other.packet_signatures)
        
        return result
    
    def decode_losses(self) -> Tuple[List[Dict], bool]:
        """
        Decode lost packets from the digest difference.
        Returns list of packet details and success flag.
        """
        signatures, success = self.ibf.decode()
        
        lost_packets = []
        for sig in signatures:
            if sig in self.packet_signatures:
                lost_packets.append(self.packet_signatures[sig])
            else:
                lost_packets.append({'signature': sig, 'unknown': True})
        
        return lost_packets, success


# ============================================================================
# METER COMPONENTS
# ============================================================================

class BatchManager:
    """
    Manages batch synchronization as described in Section 3.4.
    Each packet carries a batch_ID to ensure upstream/downstream agreement.
    """
    
    def __init__(self, batch_duration_ms: float = 10.0, timeout_ms: float = 2.0):
        """
        Args:
            batch_duration_ms: Batch duration T (default 10ms)
            timeout_ms: Extra time for downstream batches (default 2ms)
        """
        self.batch_duration = batch_duration_ms / 1000.0  # Convert to seconds
        self.timeout = timeout_ms / 1000.0
        self.current_batch_id = 0
        self.batch_start_time = 0.0
        self.simulation_time = 0.0

    def set_time(self, current_time: float):
        self.simulation_time = current_time
    
    def get_current_batch_id(self) -> int:
        """Returns the current batch ID based on time."""
        elapsed = self.simulation_time - self.batch_start_time
        return int(elapsed / self.batch_duration)
    
    def should_end_batch(self, batch_id: int, is_downstream: bool = False) -> bool:
        """
        Check if a batch should end.
        Downstream batches last T + timeout.
        """
        elapsed = self.simulation_time - self.batch_start_time
        current_batch = int(elapsed / self.batch_duration)
        
        if is_downstream:
            # Downstream batches have extra timeout
            batch_duration = self.batch_duration + self.timeout
            batch_elapsed = elapsed - (batch_id * self.batch_duration)
            return batch_elapsed >= batch_duration
        else:
            return current_batch > batch_id


class Meter:
    """
    Base class for upstream and downstream meters.
    Section 4.1 describes meter placement.
    """
    
    def __init__(self, meter_id: str, port_id: int, digest_size: int,
                 batch_manager: BatchManager):
        """
        Args:
            meter_id: Unique identifier for this meter
            port_id: Switch port this meter monitors
            digest_size: Size of traffic digest (based on expected loss rate)
            batch_manager: Shared batch manager for synchronization
        """
        self.meter_id = meter_id
        self.port_id = port_id
        self.digest_size = digest_size
        self.batch_manager = batch_manager
        
        self.batches: Dict[int, TrafficDigest] = {}
        self.completed_batches: List[Tuple[int, TrafficDigest]] = []
    
    def get_or_create_batch(self, batch_id: int) -> TrafficDigest:
        """Get existing batch or create new one."""
        if batch_id not in self.batches:
            self.batches[batch_id] = TrafficDigest(self.digest_size)
        return self.batches[batch_id]
    
    def process_packet(self, packet: Packet, switch_id: str, port_id: int, 
                    is_ingress: bool = True):
        """
        Process a packet through a meter.
        Returns True if packet was successfully processed.
        """
        if switch_id not in self.meters:
            return False
        
        switch_meters = self.meters[switch_id]
        
        for meter in switch_meters:
            if meter.port_id == port_id:
                if is_ingress and isinstance(meter, DownstreamMeter):
                    meter.process_packet(packet)
                    self.total_packets_processed += 1
                    return True
                elif not is_ingress and isinstance(meter, UpstreamMeter):
                    meter.process_packet(packet)
                    self.total_packets_processed += 1
                    return True
        
        return False
    
    def finalize_batch(self, batch_id: int) -> Optional[TrafficDigest]:
        """Finalize a batch and return it for export."""
        if batch_id in self.batches:
            digest = self.batches[batch_id]
            self.completed_batches.append((batch_id, digest))
            del self.batches[batch_id]
            return digest
        return None


class UpstreamMeter(Meter):
    """
    Upstream meter placed at output ports (Section 4.1).
    Captures packets leaving a switch/segment.
    """
    
    def process_packet(self, packet: Packet):
        """
        Process packet at upstream meter.
        Assigns batch_ID and timestamp.
        """
        batch_id = self.batch_manager.get_current_batch_id()
        
        setattr(packet, 'batch_id', batch_id)
        packet.timestamp = self.batch_manager.simulation_time
        
        digest = self.get_or_create_batch(batch_id)
        digest.insert_packet(packet)
        
        for bid in list(self.batches.keys()):
            if self.batch_manager.should_end_batch(bid, is_downstream=False):
                self.finalize_batch(bid)


class DownstreamMeter(Meter):
    """
    Downstream meter placed at input ports (Section 4.1).
    Captures packets entering a switch/segment.
    """
    
    def process_packet(self, packet: Packet):
        """
        Process packet at downstream meter.
        Uses batch_ID from packet header.
        """
        batch_id = getattr(packet, 'batch_id', self.batch_manager.get_current_batch_id())
        
        digest = self.get_or_create_batch(batch_id)
        digest.insert_packet(packet)
        
        for bid in list(self.batches.keys()):
            if self.batch_manager.should_end_batch(bid, is_downstream=True):
                self.finalize_batch(bid)


# ============================================================================
# COLLECTOR
# ============================================================================

class DigestCollector:
    """
    Central collector that receives digests from meters.
    Compares upstream/downstream pairs to detect losses.
    Section 3.1 describes the collection and comparison process.
    """
    
    def __init__(self):
        self.upstream_digests: Dict[Tuple[str, int], TrafficDigest] = {}
        self.downstream_digests: Dict[Tuple[str, int], TrafficDigest] = {}
        self.detected_losses: List[Dict] = []
    
    def receive_upstream_digest(self, meter_id: str, batch_id: int, 
                                digest: TrafficDigest):
        """Receive digest from upstream meter."""
        self.upstream_digests[(meter_id, batch_id)] = digest
    
    def receive_downstream_digest(self, meter_id: str, batch_id: int,
                                    digest: TrafficDigest):
        """Receive digest from downstream meter."""
        self.downstream_digests[(meter_id, batch_id)] = digest
    
    def compare_digests(self, upstream_meter: str, downstream_meter: str,
                        batch_id: int) -> Tuple[List[Dict], bool]:
        """
        Compare upstream and downstream digests to find lost packets.
        Returns (lost_packets, success_flag).
        """
        up_key = (upstream_meter, batch_id)
        down_key = (downstream_meter, batch_id)
        
        if up_key not in self.upstream_digests:
            return [], False
        if down_key not in self.downstream_digests:
            return [], False
        
        difference = self.upstream_digests[up_key].subtract(
            self.downstream_digests[down_key]
        )
        
        lost_packets, success = difference.decode_losses()
        
        for pkt in lost_packets:
            pkt['upstream_meter'] = upstream_meter
            pkt['downstream_meter'] = downstream_meter
            pkt['batch_id'] = batch_id
        
        self.detected_losses.extend(lost_packets)
        
        return lost_packets, success
    
    def get_total_losses(self) -> int:
        """Returns total number of detected losses."""
        return len(self.detected_losses)


# ============================================================================
# LOSS ANALYZER
# ============================================================================

class LossType(Enum):
    """Types of packet losses as classified in Section 5.1.1."""
    CONGESTION = "congestion"
    BLACKHOLE_BURSTY = "blackhole_bursty"
    BLACKHOLE_NON_BURSTY = "blackhole_non_bursty"
    BLACKHOLE_SYN = "blackhole_syn"
    RANDOM_DROP = "random_drop"
    LOOP = "loop"
    UNKNOWN = "unknown"


class RootCauseAnalyzer:
    """
    Analyzes lost packets to infer root causes.
    Section 5.1 describes the classification algorithms.
    """
    
    def __init__(self, 
                 t_gap_us: float = 20.0,
                 n_burst: int = 5,
                 n_bb: int = 30,
                 n_nb: int = 5,
                 p_syn: float = 0.9,
                 p_rand: float = 0.5,
                 long_term_interval_ms: float = 100.0):
        """
        Initialize with parameters from Algorithm 1 and 2 (Section 5.1.2).
        """
        self.t_gap = t_gap_us / 1e6
        self.n_burst = n_burst
        self.n_bb = n_bb
        self.n_nb = n_nb
        self.p_syn = p_syn
        self.p_rand = p_rand
        self.long_term_interval = long_term_interval_ms / 1000.0
        
        self.classifications: Dict[int, LossType] = {}
    
    def analyze_batch(self, losses: List[Dict]) -> Dict[int, LossType]:
        """
        Analyze a batch of losses (Algorithm 1).
        First classifies bursty losses.
        """
        if not losses:
            return {}
        
        sorted_losses = sorted(losses, key=lambda x: x.get('timestamp', 0))
        
        classifications = {i: LossType.UNKNOWN for i in range(len(sorted_losses))}
        
        i = 0
        while i < len(sorted_losses):
            burst_end = self._find_burst(sorted_losses, i)
            
            if burst_end - i >= self.n_burst:
                burst_losses = sorted_losses[i:burst_end]
                burst_type = self._classify_burst(burst_losses)
                
                for j in range(i, burst_end):
                    classifications[j] = burst_type
                
                i = burst_end
            else:
                i += 1
        
        return classifications
    
    def _find_burst(self, losses: List[Dict], start: int) -> int:
        """
        Find the end of a burst starting at 'start'.
        A burst has gaps < t_gap between consecutive losses.
        """
        end = start + 1
        
        while end < len(losses):
            gap = losses[end]['timestamp'] - losses[end-1]['timestamp']
            if gap > self.t_gap:
                break
            end += 1
        
        return end
    
    def _classify_burst(self, burst_losses: List[Dict]) -> LossType:
        """
        Classify a burst as congestion or blackhole (Algorithm 1, lines 15-24).
        """
        flow_losses = defaultdict(list)
        for loss in burst_losses:
            flow = loss.get('flow', None)
            if flow:
                flow_losses[flow].append(loss)
        
        for flow, losses in flow_losses.items():
            if not self._is_consecutive(losses):
                return LossType.CONGESTION
        
        # Check if any flow lost > n_bb packets (approximately one cwnd)
        blackhole_detected = False
        for flow, losses in flow_losses.items():
            if len(losses) > self.n_bb:
                blackhole_detected = True
        
        if blackhole_detected:
            return LossType.BLACKHOLE_BURSTY
        else:
            return LossType.CONGESTION
    
    def _is_consecutive(self, losses: List[Dict]) -> bool:
        """
        Check if losses have consecutive IP_IDs.
        Consecutive losses indicate blackhole pattern.
        """
        if len(losses) <= 1:
            return True
        
        ip_ids = sorted([loss.get('ip_id', 0) for loss in losses])
        
        for i in range(1, len(ip_ids)):
            if ip_ids[i] - ip_ids[i-1] > 1:
                return False
        
        return True
    
    def long_term_analysis(self, losses: List[Dict], 
                            classifications: Dict[int, LossType]) -> Dict[int, LossType]:
        """
        Perform long-term analysis on unclassified losses (Algorithm 2).
        Runs every long_term_interval (e.g., 100ms).
        """
        unclassified = [
            (i, loss) for i, loss in enumerate(losses)
            if classifications.get(i) == LossType.UNKNOWN
        ]
        
        if not unclassified:
            return classifications
        
        flow_losses = defaultdict(list)
        for i, loss in unclassified:
            flow = loss.get('flow', None)
            if flow:
                flow_losses[flow].append((i, loss))
        
        for flow, flow_loss_list in flow_losses.items():
            if len(flow_loss_list) >= self.n_nb:
                losses_only = [l for _, l in flow_loss_list]
                if self._is_consecutive(losses_only):
                    for i, _ in flow_loss_list:
                        classifications[i] = LossType.BLACKHOLE_NON_BURSTY
        
        unclassified = [
            (i, loss) for i, loss in enumerate(losses)
            if classifications.get(i) == LossType.UNKNOWN
        ]
        
        syn_count = sum(1 for _, loss in unclassified if loss.get('tcp_syn', False))
        if unclassified and (syn_count / len(unclassified)) > self.p_syn:
            for i, loss in unclassified:
                if loss.get('tcp_syn', False):
                    classifications[i] = LossType.BLACKHOLE_SYN
        
        unclassified = [
            (i, loss) for i, loss in enumerate(losses)
            if classifications.get(i) == LossType.UNKNOWN
        ]
        
        if unclassified and self._is_random_distribution([l for _, l in unclassified]):
            for i, _ in unclassified:
                classifications[i] = LossType.RANDOM_DROP
        
        for i, loss in enumerate(losses):
            if loss.get('ttl', 1) == 0:
                classifications[i] = LossType.LOOP
        
        return classifications
    
    def _is_random_distribution(self, losses: List[Dict]) -> bool:
        """
        Check if losses are randomly distributed over time (Algorithm 2, lines 15-22).
        Divides time into n equal bins and checks fraction of non-empty bins.
        """
        if not losses:
            return False
        
        n = len(losses)
        timestamps = [l.get('timestamp', 0) for l in losses]
        
        if not timestamps or max(timestamps) == min(timestamps):
            return False
        
        min_time = min(timestamps)
        max_time = max(timestamps)
        time_range = max_time - min_time
        bin_size = time_range / n
        
        bins = [0] * n
        for ts in timestamps:
            bin_idx = int((ts - min_time) / bin_size)
            if bin_idx >= n:
                bin_idx = n - 1
            bins[bin_idx] += 1
        
        non_empty = sum(1 for b in bins if b > 0)
        fraction = non_empty / n
        
        return fraction > self.p_rand


class ACLRuleAnalyzer:
    """
    Detects corrupted ACL rules based on blackhole losses.
    Section 5.2 describes the rule correlation algorithm.
    """
    
    def __init__(self):
        self.acl_rules: List[Dict] = []
    
    def load_acl_rules(self, rules: List[Dict]):
        """
        Load ACL rules with format:
        {
            'priority': int,
            'match': {'src_ip': str, 'dst_ip': str, ...},
            'action': 'accept' or 'deny'
        }
        """
        self.acl_rules = sorted(rules, key=lambda r: r.get('priority', 0))
    
    def find_corrupted_rules(self, blackhole_losses: List[Dict]) -> List[int]:
        """
        Find candidate rules that may be corrupted (Section 5.2).
        Considers three cases:
        (a) Deny rule's match field corrupted
        (b) Accept rule's match field corrupted
        (c) Accept rule's action changed to deny
        
        Returns list of candidate rule indices.
        """
        if not blackhole_losses:
            return []
        
        candidates = []
        
        # Case (a): Check if all losses could match a deny rule with 1-bit flip
        for i, rule in enumerate(self.acl_rules):
            if rule['action'] == 'deny':
                if self._check_one_bit_flip_match(rule, blackhole_losses):
                    candidates.append(i)
        
        # Case (b) and (c): Check if all losses match the same accept rule
        matching_rules = []
        for i, rule in enumerate(self.acl_rules):
            if rule['action'] == 'accept':
                if all(self._packet_matches_rule(loss, rule) for loss in blackhole_losses):
                    matching_rules.append(i)
        
        candidates.extend(matching_rules)
        
        return list(set(candidates))
    
    def _packet_matches_rule(self, packet: Dict, rule: Dict) -> bool:
        """Check if a packet matches an ACL rule."""
        match = rule.get('match', {})
        flow = packet.get('flow', ())
        
        if not flow or len(flow) < 5:
            return False
        
        src_ip, dst_ip, src_port, dst_port, protocol = flow
        
        if match.get('src_ip') and match['src_ip'] != src_ip:
            return False
        if match.get('dst_ip') and match['dst_ip'] != dst_ip:
            return False
        if match.get('src_port') and match['src_port'] != src_port:
            return False
        if match.get('dst_port') and match['dst_port'] != dst_port:
            return False
        if match.get('protocol') and match['protocol'] != protocol:
            return False
        
        return True
    
    def _check_one_bit_flip_match(self, rule: Dict, losses: List[Dict]) -> bool:
        """
        Check if a 1-bit flip in rule could match all losses.
        Simplified version - in practice would enumerate all possible flips.
        """
        # TODO
        return False


# ============================================================================
# NETWORK DEPLOYMENT
# ============================================================================

class NetworkTopology:
    """
    Represents the network topology for meter placement.
    Section 4 describes deployment strategies.
    """
    
    def __init__(self):
        self.switches: Dict[str, Dict] = {}
        self.links: List[Tuple[str, str]] = []
        self.hosts: Set[str] = set()
    
    def add_switch(self, switch_id: str, num_ports: int):
        """Add a switch to the topology."""
        self.switches[switch_id] = {
            'num_ports': num_ports,
            'upstream_meters': {},
            'downstream_meters': {}
        }
    
    def add_link(self, src: str, dst: str):
        """Add a bidirectional link between switches/hosts."""
        self.links.append((src, dst))
        self.links.append((dst, src))
    
    def add_host(self, host_id: str):
        """Add a host to the topology."""
        self.hosts.add(host_id)
    
    def deploy_meters_full(self, digest_size: int, batch_manager: BatchManager) -> Dict[str, List[Meter]]:
        """
        Deploy meters for full coverage (Section 4.1).
        Upstream meter at each output port, downstream meter at each input port.
        """
        all_meters = {}
        
        for switch_id, switch_info in self.switches.items():
            meters = []
            
            for port in range(switch_info['num_ports']):
                # Upstream meter (after ingress pipeline, before buffer)
                um = UpstreamMeter(
                    meter_id=f"{switch_id}_UM_port{port}",
                    port_id=port,
                    digest_size=digest_size,
                    batch_manager=batch_manager
                )
                
                # Downstream meter (at input port)
                dm = DownstreamMeter(
                    meter_id=f"{switch_id}_DM_port{port}",
                    port_id=port,
                    digest_size=digest_size,
                    batch_manager=batch_manager
                )
                
                meters.extend([um, dm])
                switch_info['upstream_meters'][port] = um
                switch_info['downstream_meters'][port] = dm
            
            all_meters[switch_id] = meters
        
        return all_meters
    
    def deploy_meters_blackbox(self, blackbox_switches: Set[str],
                                digest_size: int,
                                batch_manager: BatchManager) -> Dict[str, List[Meter]]:
        """
        Deploy meters for incremental deployment (Section 4.2).
        Treats specified switches as blackboxes.
        Each downstream meter maintains separate digests for each upstream meter.
        """
        all_meters = {}
        
        for switch_id, switch_info in self.switches.items():
            if switch_id in blackbox_switches:
                continue
            
            meters = []
            
            for port in range(switch_info['num_ports']):
                um = UpstreamMeter(
                    meter_id=f"{switch_id}_UM_port{port}",
                    port_id=port,
                    digest_size=digest_size,
                    batch_manager=batch_manager
                )
                
                # Downstream meter needs larger digest in blackbox case
                dm = DownstreamMeter(
                    meter_id=f"{switch_id}_DM_port{port}",
                    port_id=port,
                    digest_size=digest_size,
                    batch_manager=batch_manager
                )
                
                meters.extend([um, dm])
            
            all_meters[switch_id] = meters
        
        return all_meters


# ============================================================================
# MAIN LOSSRADAR SYSTEM
# ============================================================================
from collections import defaultdict
class LossRadarSystem:
    """
    Main LossRadar system coordinating all components.
    Implements the complete architecture from Figure 2.
    """
    
    def __init__(self, 
                topology: NetworkTopology,
                digest_size: int = 1000,
                batch_duration_ms: float = 10.0,
                enable_root_cause_analysis: bool = True):
        """
        Initialize complete LossRadar system.
        
        Args:
            topology: Network topology with switches and links
            digest_size: Size of each digest (based on expected loss rate)
            batch_duration_ms: Batch duration T (default 10ms)
            enable_root_cause_analysis: Enable root cause analyzer
        """
        self.topology = topology
        self.digest_size = digest_size
        self.batch_manager = BatchManager(batch_duration_ms)
        self.digest_collector = DigestCollector()
        
        self.meters = topology.deploy_meters_full(digest_size, self.batch_manager)
        
        self.root_cause_analyzer = RootCauseAnalyzer() if enable_root_cause_analysis else None
        self.acl_analyzer = ACLRuleAnalyzer()
        
        self.total_packets_processed = 0
        self.total_losses_detected = 0
        self.loss_reports: List[Dict] = []

    def reset(self):
        """Resets the system state for a new simulation run."""
        self.digest_collector = DigestCollector()
        self.meters = self.topology.deploy_meters_full(self.digest_size, self.batch_manager)
        self.total_packets_processed = 0
        self.total_losses_detected = 0
        self.loss_reports = []
    
    def process_packet(self, packet: Packet, switch_id: str, port_id: int, 
                        is_ingress: bool = True):
        """
        Process a packet through a meter.
        
        Args:
            packet: The packet to process
            switch_id: Switch processing the packet
            port_id: Port number
            is_ingress: True for ingress (downstream meter), False for egress (upstream meter)
        """
        if switch_id not in self.meters:
            return
        
        switch_meters = self.meters[switch_id]
        
        for meter in switch_meters:
            if meter.port_id == port_id:
                if is_ingress and isinstance(meter, DownstreamMeter):
                    meter.process_packet(packet)
                    break
                elif not is_ingress and isinstance(meter, UpstreamMeter):
                    meter.process_packet(packet)
                    break
        
        self.total_packets_processed += 1
    
    def collect_digests(self):
        """
        Collect completed digests from all meters and send to collector.
        This would run periodically (e.g., every batch interval).
        """
        for switch_id, switch_meters in self.meters.items():
            for meter in switch_meters:
                while meter.completed_batches:
                    batch_id, digest = meter.completed_batches.pop(0)
                    
                    if isinstance(meter, UpstreamMeter):
                        self.digest_collector.receive_upstream_digest(
                            meter.meter_id, batch_id, digest
                        )
                    else:
                        self.digest_collector.receive_downstream_digest(
                            meter.meter_id, batch_id, digest
                        )
    
    def detect_losses(self):
        """
        Compare digests to detect losses.
        Matches upstream/downstream meter pairs.
        """
        all_decodable_flows = set()
        collision_info = {}
        flow_classification = {}
        total_decoded = 0
        total_failed = 0
        
        for src, dst in self.topology.links:
            if src not in self.topology.switches or dst not in self.topology.switches:
                continue
            
            src_switch = self.topology.switches[src]
            dst_switch = self.topology.switches[dst]
            
            for batch_id in range(self.batch_manager.get_current_batch_id() + 1):
                for port in range(src_switch['num_ports']):
                    um_id = f"{src}_UM_port{port}"
                    
                    for dst_port in range(dst_switch['num_ports']):
                        dm_id = f"{dst}_DM_port{dst_port}"
                        
                        losses, success = self.digest_collector.compare_digests(
                            um_id, dm_id, batch_id
                        )
                        
                        if success:
                            total_decoded += 1
                            for loss in losses:
                                flow = loss.get('flow')
                                if flow:
                                    all_decodable_flows.add(flow)
                        else:
                            total_failed += 1
                        
                        if losses:
                            self.total_losses_detected += len(losses)
                            self._handle_detected_losses(losses, um_id, dm_id)
        
        return {
            'decodable_flows': list(all_decodable_flows),
            'collisions': collision_info,
            'flow_classification': flow_classification,
            'total_decoded_batches': total_decoded,
            'total_failed_batches': total_failed
        }
    
    def _handle_detected_losses(self, losses: List[Dict], 
                                upstream_meter: str, downstream_meter: str):
        """Handle detected losses with optional root cause analysis."""
        loss_report = {
            'timestamp': time.time(),
            'upstream_meter': upstream_meter,
            'downstream_meter': downstream_meter,
            'num_losses': len(losses),
            'losses': losses
        }
        
        if self.root_cause_analyzer:
            classifications = self.root_cause_analyzer.analyze_batch(losses)
            
            for i, loss in enumerate(losses):
                loss['loss_type'] = classifications.get(i, LossType.UNKNOWN).value
            
            loss_report['classifications'] = classifications
        
        self.loss_reports.append(loss_report)
    
    def get_statistics(self) -> Dict:
        losstypes = defaultdict(int)
        for report in self.lossreports:
            for loss in report['losses']:
                losstype = loss.get('losstype', 'unknown')
                losstypes[losstype] += 1
        total_packets = self.totalpacketsprocessed
        total_losses = self.totallossesdetected
        loss_rate = total_losses / total_packets if total_packets > 0 else 0
        return {
            'totalpacketsprocessed': total_packets,
            'totallossesdetected': total_losses,
            'lossrate': loss_rate,
            'losstypes': dict(losstypes),
            'numlossreports': len(self.lossreports)
        }
    
    def analyze_acl_corruption(self, acl_rules: List[Dict]) -> List[int]:
        """
        Analyze blackhole losses for ACL rule corruption.
        
        Args:
            acl_rules: List of ACL rules to check
            
        Returns:
            List of candidate corrupted rule indices
        """
        self.acl_analyzer.load_acl_rules(acl_rules)
        
        blackhole_losses = []
        for report in self.loss_reports:
            for loss in report['losses']:
                loss_type = loss.get('loss_type', '')
                if 'blackhole' in loss_type:
                    blackhole_losses.append(loss)
        
        return self.acl_analyzer.find_corrupted_rules(blackhole_losses)

def load_flows_from_file(filepath: str) -> List[Dict]:
    """
    Load flows from a text file.
    
    Expected format (36 characters per line):
    - src_ip: 12 chars (3 digits per octet, e.g., 040244221208 = 40.244.221.208)
    - dst_ip: 12 chars (3 digits per octet)
    - src_port: 5 chars
    - dst_port: 5 chars
    - protocol: 2 chars (06=TCP, 17=UDP)
    
    Example: 040244221208215161106143341200002206
    
    Args:
        filepath: Path to the flow file
        
    Returns:
        List of flow dictionaries
    """
    flows = []
    
    def parse_ip_from_12digits(ip_str: str) -> str:
        """Convert 12-digit IP string to dotted notation."""
        if len(ip_str) != 12:
            raise ValueError(f"IP string must be 12 characters, got {len(ip_str)}")
        
        octet1 = int(ip_str[0:3])
        octet2 = int(ip_str[3:6])
        octet3 = int(ip_str[6:9])
        octet4 = int(ip_str[9:12])
        
        if not all(0 <= octet <= 255 for octet in [octet1, octet2, octet3, octet4]):
            raise ValueError(f"Invalid IP octets in {ip_str}")
        
        return f"{octet1}.{octet2}.{octet3}.{octet4}"
    
    with open(filepath, 'r') as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            
            if len(line) != 36:
                print(f"Warning: Line {line_num} has length {len(line)}, expected 36. Skipping: {line}")
                continue

            try:
                src_ip_raw = line[0:12]
                dst_ip_raw = line[12:24]
                src_port = int(line[24:29])
                dst_port = int(line[29:34])
                protocol = int(line[34:36])
                
                src_ip = parse_ip_from_12digits(src_ip_raw)
                dst_ip = parse_ip_from_12digits(dst_ip_raw)
                
                if protocol not in [6, 17]:
                    print(f"Warning: Line {line_num} has unusual protocol {protocol}")
                
                if not (0 <= src_port <= 65535 and 0 <= dst_port <= 65535):
                    print(f"Warning: Line {line_num} has invalid port. Skipping.")
                    continue
                
                packet_count = random.randint(1, 100)
                
                flows.append({
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'src_port': src_port,
                    'dst_port': dst_port,
                    'protocol': protocol,
                    'packet_count': packet_count
                })
                
            except (ValueError, IndexError) as e:
                print(f"Warning: Error parsing line {line_num}: {e}. Skipping: {line}")
                continue
    
    print(f"Successfully loaded {len(flows)} flows from {filepath}")
    return flows


def load_flows_from_directory(dirpath: str) -> List[Dict]:
    """
    Load flows from all .txt files in a directory.
    
    Args:
        dirpath: Path to directory containing flow files
        
    Returns:
        Combined list of flow dictionaries from all files
    """
    import os
    
    all_flows = []
    
    if not os.path.isdir(dirpath):
        raise ValueError(f"Directory not found: {dirpath}")
    
    txt_files = [f for f in os.listdir(dirpath) if f.endswith('.txt')]
    
    if not txt_files:
        print(f"Warning: No .txt files found in {dirpath}")
        return all_flows
    
    print(f"Found {len(txt_files)} flow files in directory")
    
    for filename in txt_files:
        filepath = os.path.join(dirpath, filename)
        print(f"Loading flows from {filename}...")
        flows = load_flows_from_file(filepath)
        all_flows.extend(flows)
        print(f"  Loaded {len(flows)} flows")
    
    print(f"Total flows loaded: {len(all_flows)}")
    return all_flows