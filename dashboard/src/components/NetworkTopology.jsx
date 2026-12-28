import { useState, useEffect, useRef, useMemo, memo } from 'react';
import * as d3 from 'd3';
import { getDeviceDisplayName, getDeviceIcon, isVisibleDevice, isVisibleDeviceIp } from '../utils/deviceUtils';

const normalizeId = (id = "") => {
  if (!id) return "";
  try {
    let prev = null;
    let result = String(id);
    for (let i = 0; i < 5; i++) {
      if (result === prev) break;
      prev = result;
      result = decodeURIComponent(result);
    }
    let clean = result.trim().toLowerCase().replace(/[-.]/g, ':');
    if (clean.startsWith('of:')) return clean;
    return clean;
  } catch {
    return String(id).trim().toLowerCase().replace(/[-.]/g, ':');
  }
};

const NetworkTopology = ({ flows = [], hosts = [], onosStatus = { state: 'initializing', hosts: 0, is_ready: false }, selectedDeviceId, hoveredDeviceId, onDeviceSelect, onDeviceHover }) => {
  const svgRef = useRef();
  const simulationRef = useRef(null);
  const nodePositionsRef = useRef(new Map());
  const previousTopologyHash = useRef("");
  const onDeviceSelectRef = useRef(onDeviceSelect);
  const onDeviceHoverRef = useRef(onDeviceHover);
  const selectedDeviceIdRef = useRef(selectedDeviceId);
  const hoveredDeviceIdRef = useRef(hoveredDeviceId);

  const [hoveredNode, setHoveredNode] = useState(null);
  const [tooltipPos, setTooltipPos] = useState({ x: 0, y: 0 });

  useEffect(() => {
    onDeviceSelectRef.current = onDeviceSelect;
    onDeviceHoverRef.current = onDeviceHover;
    selectedDeviceIdRef.current = selectedDeviceId;
    hoveredDeviceIdRef.current = hoveredDeviceId;
  }, [onDeviceSelect, onDeviceHover, selectedDeviceId, hoveredDeviceId]);

  const graphData = useMemo(() => {
    const nodesMap = new Map();
    const linksMap = new Map();
    
    const width = 800;

    nodesMap.set('CONTROLLER', {
      id: 'CONTROLLER',
      label: 'ONOS Controller',
      type: 'controller',
      status: onosStatus.is_ready ? 'Trusted' : 'Offline',
      // Trust is no longer fabricated based on onosStatus.is_ready
      activity: onosStatus.is_ready ? 100 : 0,
      vendor: 'ONOS',
      icon: '🧠',
      fx: 400,
      fy: 40
    });

    hosts.forEach(h => {
      if (!isVisibleDevice(h)) return;
      const id = normalizeId(h.device_id);
      if (!id) return;

      if (!nodesMap.has(id)) {
        const primaryIp = Array.isArray(h.associated_ips) ? h.associated_ips[0] : (h.associated_ips || h.ips?.[0] || h.ip || h.primary_ip);
        
        nodesMap.set(id, {
          id,
          label: getDeviceDisplayName(h),
          icon: getDeviceIcon(h),
          tag: h.tag,
          owner: h.owner,
          alias: h.alias,
          status: h.status || 'Offline',
          lifecycle_state: h.lifecycle_state || 'initializing',
          enforcement_state: h.enforcement_state || 'normal',
          trust_state: h.trust_state || 'medium',
          trust: h.trustScore !== undefined ? h.trustScore : undefined,
          activity: 5,
          type: h.identity_type || 'physical_mac',
          vendor: h.vendor || 'Generic',
          ip: primaryIp || 'No IP',
          switch_id: h.switch_id || '',
          switch_port: h.switch_port || '',
          is_sdn: h.is_sdn || false,
          target_y: 420
        });
      }

      if (h.switch_id && !nodesMap.has(h.switch_id)) {
        const swLabel = 'OVS Switch';
        nodesMap.set(h.switch_id, {
          id: h.switch_id,
          label: swLabel,
          type: 'switch',
          status: 'Trusted',
          // Do not fabricate trust for gateway
          activity: 50,
          vendor: 'Open vSwitch',
          target_y: 350
        });

        linksMap.set(`gw-${h.switch_id}`, {
          source: 'CONTROLLER',
          target: h.switch_id,
          type: 'control',
          value: 3,
          isBlocked: h.enforcement_state === 'BLOCK' || h.enforcement_state === 'ISOLATE'
        });
      } else if (h.switch_id && linksMap.has(`gw-${h.switch_id}`)) {
          // If the link already exists, make sure it animates if ANY host is blocked
          if (h.enforcement_state === 'BLOCK' || h.enforcement_state === 'ISOLATE') {
              linksMap.get(`gw-${h.switch_id}`).isBlocked = true;
          }
      }

      if (h.switch_id && nodesMap.has(h.switch_id)) {
        linksMap.set(`sw-${id}`, {
          source: h.switch_id,
          target: id,
          type: 'dataplane',
          value: 2,
          isBlocked: h.enforcement_state === 'BLOCK' || h.enforcement_state === 'ISOLATE'
        });
      }
    });

    flows.forEach(f => {
      const srcIp = f.source_ip || f.src_ip;
      const dstIp = f.destination_ip || f.dst_ip;
      if (srcIp && !isVisibleDeviceIp(srcIp)) return;
      if (dstIp && !isVisibleDeviceIp(dstIp)) return;
      const src = normalizeId(f.src_id || f.src_ip || f.source_ip);
      const dst = normalizeId(f.dst_id || f.dst_ip || f.destination_ip);

      if (!src || !dst || src === dst) return;
      if (nodesMap.has(src) && nodesMap.has(dst)) {
        const prediction = f.prediction || f.prediction_label || 'Benign';
        const pair = [src, dst].sort().join('-');
        if (!linksMap.has(pair)) {
          linksMap.set(pair, {
            source: src,
            target: dst,
            value: 2,
            type: 'traffic',
            isBlocked: prediction !== 'Benign'
          });
        }
      }
    });

    // Fallback for orphaned nodes
    nodesMap.forEach(node => {
      if (node.id === 'CONTROLLER' || node.type === 'switch') return;
      const isConnected = Array.from(linksMap.values()).some(
        l => l.source === node.id || l.target === node.id
      );
      if (!isConnected) {
        linksMap.set(`gw-${node.id}`, {
          source: 'CONTROLLER', // Fallback topology
          target: node.id,
          type: 'gateway',
          value: 1
        });
      }
    });

    // Hierarchy Grouping
    const switches = Array.from(nodesMap.values()).filter(n => n.type === 'switch');
    switches.forEach((sw, i) => {
      sw.fx = width / 2 + (i - (switches.length - 1) / 2) * 400;
      sw.fy = 350; 
      
      const attachedHosts = Array.from(nodesMap.values()).filter(n => n.switch_id === sw.id && n.is_sdn);
      attachedHosts.forEach((host, j) => {
        host.fx = sw.fx + (j - (attachedHosts.length - 1) / 2) * 120;
        host.fy = sw.fy + 350;
      });
    });

    const nodes = Array.from(nodesMap.values());
    const links = Array.from(linksMap.values()).filter(l => 
      nodesMap.has(l.source) && nodesMap.has(l.target)
    );
    return { nodes, links, nodesMap };
  }, [flows, hosts, onosStatus]);

  // Restore cached positions in an effect
  useEffect(() => {
    graphData.nodes.forEach(n => {
      if (!n.fx && nodePositionsRef.current.has(n.id)) {
        const cached = nodePositionsRef.current.get(n.id);
        n.x = cached.x;
        n.y = cached.y;
      }
    });
  }, [graphData.nodes]);

  useEffect(() => {
    if (!svgRef.current) return;
    const width = 1600;
    const height = 1000;
    
    const svg = d3.select(svgRef.current).attr('viewBox', [0, 0, width, height]);
    
    if (svg.select('g.container').empty()) {
      svg.append('style').text(`
        @keyframes pulse { 0% { stroke-width: 2; } 50% { stroke-width: 6; } 100% { stroke-width: 2; } }
        @keyframes blink { 0% { opacity: 1; } 50% { opacity: 0.3; } 100% { opacity: 1; } }
        @keyframes flow { from { stroke-dashoffset: 20; } to { stroke-dashoffset: 0; } }
        .link-blocked { animation: pulse 1s infinite; stroke: #ef4444 !important; }
        .link-isolate { animation: blink 0.8s infinite; stroke: #f87171 !important; stroke-dasharray: 4,4; }
        .link-monitor { animation: flow 2s linear infinite; stroke-dasharray: 4,4; }
        .node-glow-low { filter: drop-shadow(0 0 8px rgba(239, 68, 68, 0.6)); }
        .node-glow-high { filter: drop-shadow(0 0 8px rgba(16, 185, 129, 0.6)); }
      `);
      
      const g = svg.append('g').attr('class', 'container');
      const zoom = d3.zoom().scaleExtent([0.5, 3]).on('zoom', (event) => g.attr('transform', event.transform));
      svg.call(zoom);
      g.append('g').attr('class', 'links');
      g.append('g').attr('class', 'nodes');
    }

    const { nodes, links } = graphData;
    
    if (nodes.length === 0) {
      if (svg.select('.empty-state').empty()) {
         svg.append('text').attr('class', 'empty-state').attr('x', width / 2).attr('y', height / 2).attr('text-anchor', 'middle').attr('fill', '#475569').text('Waiting for SDN topology...');
      }
      return;
    }
    svg.select('.empty-state').remove();

    if (!simulationRef.current) {
        simulationRef.current = d3.forceSimulation()
          .force('link', d3.forceLink().id(d => d.id).distance(200))
          .force('charge', d3.forceManyBody().strength(-600))
          .force('x', d3.forceX(width / 2).strength(0.1))
          .force('y', d3.forceY(d => d.target_y || 500).strength(0.5))
          .force('collision', d3.forceCollide().radius(60));
    }
    
    const simulation = simulationRef.current;
    
    // Hash topology structure (IDs only) to detect true changes
    const currentTopologyHash = nodes.map(n => n.id).sort().join(',') + '|' + links.map(l => (l.source.id || l.source) + '-' + (l.target.id || l.target)).sort().join(',');
    const topologyChanged = currentTopologyHash !== previousTopologyHash.current;
    previousTopologyHash.current = currentTopologyHash;

    const gContainer = svg.select('g.container');
    
    const linkSelection = gContainer.select('g.links')
      .selectAll('line')
      .data(links, d => (d.source.id || d.source) + '-' + (d.target.id || d.target))
      .join('line')
      .attr('stroke', d => d.type === 'control' ? '#6366f1' : '#334155')
      .attr('stroke-width', d => d.type === 'control' ? 3 : 2)
      .attr('stroke-dasharray', d => !d.isBlocked ? '5,5' : 'none')
      .attr('stroke-width', d => d.type === 'control' ? 4 : d.isBlocked ? 4 : 2)
      .attr('class', d => {
        let classes = '';
        if (!d.isBlocked) classes += 'animate-flow ';
        
        const targetNode = typeof d.target === 'object' ? d.target : nodes.find(n => n.id === d.target);
        if (!targetNode) return classes;
        if (targetNode.enforcement_state === 'BLOCK') return classes + 'link-blocked';
        if (targetNode.enforcement_state === 'ISOLATE') return classes + 'link-isolate';
        if (targetNode.status === 'Monitor') return classes + 'link-monitor';
        return classes;
      });

    const nodeSelection = gContainer.select('g.nodes')
      .selectAll('g.node')
      .data(nodes, d => d.id)
      .join('g')
      .attr('class', 'node')
      .call(d3.drag()
        .on('start', (event, d) => {
          if (!event.active) simulation.alphaTarget(0.3).restart();
          d.fx = d.x; d.fy = d.y;
        })
        .on('drag', (event, d) => {
          d.fx = event.x; d.fy = event.y;
        })
        .on('end', (event, d) => {
          if (!event.active) simulation.alphaTarget(0);
          if (d.type !== 'switch' && d.type !== 'controller') {
            d.fx = null; d.fy = null;
          }
        }))
      .on('mouseenter', (event, d) => {
        setHoveredNode(d);
        setTooltipPos({ x: event.clientX, y: event.clientY });
        if (onDeviceHoverRef.current) onDeviceHoverRef.current(d.id);
      })
      .on('mouseleave', () => {
        setHoveredNode(null);
        if (onDeviceHoverRef.current) onDeviceHoverRef.current(null);
      })
      .on('click', (event, d) => {
        if (onDeviceSelectRef.current) onDeviceSelectRef.current(d.id);
      });

    nodeSelection.selectAll('*').remove();

    nodeSelection.append('circle')
      .attr('r', d => d.type === 'controller' ? 35 : (d.type === 'switch' ? 30 : 20))
      .attr('fill', d => {
        if (d.type === 'controller') return '#3b82f6';
        if (d.type === 'switch') return '#06b6d4';
        if (d.enforcement_state === 'blocked' || d.status === 'Blocked') return '#ef4444';
        if (d.enforcement_state === 'isolate' || d.status === 'Isolate') return '#a855f7';
        if (d.enforcement_state === 'rate_limit' || d.status === 'Monitor' || d.status === 'Throttle') return '#f97316';
        return '#10b981';
      })
      .attr('stroke', d => (selectedDeviceIdRef.current === d.id || hoveredDeviceIdRef.current === d.id) ? '#00d4ff' : '#0f172a')
      .attr('stroke-width', d => (selectedDeviceIdRef.current === d.id || hoveredDeviceIdRef.current === d.id) ? 5 : 3)
      .style('filter', d => (selectedDeviceIdRef.current === d.id || hoveredDeviceIdRef.current === d.id) ? 'drop-shadow(0 0 12px rgba(0,212,255,0.6))' : 'none');

    nodeSelection.append('text')
      .attr('text-anchor', 'middle')
      .attr('y', 8)
      .attr('font-size', d => d.type === 'controller' ? '24px' : (d.type === 'switch' ? '20px' : '16px'))
      .text(d => d.icon || '');

    nodeSelection.append('text')
      .attr('text-anchor', 'middle')
      .attr('y', d => d.type === 'controller' ? 55 : (d.type === 'switch' ? 50 : 40))
      .attr('fill', '#fff')
      .attr('font-size', '12px')
      .attr('font-weight', 'bold')
      .text(d => d.label);

    nodeSelection.append('text')
      .attr('text-anchor', 'middle')
      .attr('y', d => d.type === 'controller' ? 70 : (d.type === 'switch' ? 65 : 55))
      .attr('fill', '#94a3b8')
      .attr('font-size', '10px')
      .attr('font-family', 'monospace')
      .text(d => (d.type === 'controller' || d.type === 'switch') ? '' : (d.ip && d.ip !== 'No IP' ? d.ip : d.id));

    simulation.nodes(nodes);
    simulation.force('link').links(links);
    
    if (topologyChanged) {
        simulation.alpha(0.3).restart();
    }

    simulation.on('tick', () => {
      nodes.forEach(d => {
        if (!d.fx) {
          const radius = d.type === 'controller' ? 35 : (d.type === 'switch' ? 30 : 20);
          d.x = Math.max(radius, Math.min(width - radius, d.x));
          d.y = Math.max(260, Math.min(height - radius, d.y));
          nodePositionsRef.current.set(d.id, { x: d.x, y: d.y });
        }
      });

      linkSelection
        .attr('x1', d => d.source.x)
        .attr('y1', d => d.source.y)
        .attr('x2', d => d.target.x)
        .attr('y2', d => d.target.y);

      nodeSelection.attr('transform', d => `translate(${d.x},${d.y})`);
    });

  }, [graphData]);

  useEffect(() => {
    if (!svgRef.current) return;
    d3.select(svgRef.current)
      .selectAll('g.node circle')
      .attr('stroke', d => (selectedDeviceId === d.id || hoveredDeviceId === d.id) ? '#00d4ff' : '#0f172a')
      .attr('stroke-width', d => (selectedDeviceId === d.id || hoveredDeviceId === d.id) ? 5 : 3)
      .style('filter', d => (selectedDeviceId === d.id || hoveredDeviceId === d.id) ? 'drop-shadow(0 0 12px rgba(0,212,255,0.6))' : 'none');
  }, [selectedDeviceId, hoveredDeviceId, graphData]);

  return (
    <div className="w-full h-full min-h-[500px] relative">
      <svg ref={svgRef} className="w-full h-full overflow-visible" />

      {hoveredNode && hoveredNode.type !== 'controller' && (
        <div 
          className="fixed z-[60] bg-slate-900 border border-white/10 p-3 rounded-xl shadow-2xl pointer-events-none animate-in fade-in zoom-in-95 duration-150"
          style={{ left: tooltipPos.x + 15, top: tooltipPos.y + 15 }}
        >
          <div className="text-xs font-black text-white mb-1 uppercase tracking-widest flex items-center gap-1.5">
            <span>{hoveredNode.icon || '💻'}</span> {hoveredNode.label}
          </div>
          <div className="text-[10px] text-slate-400 font-mono mb-2">
            MAC: {hoveredNode.id}
          </div>
          <div className="text-[10px] text-slate-400 font-mono mb-2">
            IP: {hoveredNode.ip && hoveredNode.ip !== 'Unknown IP' ? hoveredNode.ip : 'No IP'}
          </div>
          <div className="flex items-center gap-2 text-[9px] font-bold uppercase tracking-widest">
            <span className={`${hoveredNode.status === 'Blocked' || hoveredNode.status === 'Offline' ? 'text-red-400' : 'text-emerald-400'}`}>{hoveredNode.status}</span>
            <span className="text-slate-500">•</span>
            <span className="text-slate-300">
              Trust: {hoveredNode.trust !== undefined ? `${Math.round(hoveredNode.trust)}%` : 'Initializing'}
            </span>
            <span className="text-slate-500">•</span>
            <span className="text-brand">{hoveredNode.vendor}</span>
          </div>
        </div>
      )}


      <div className="absolute top-3 right-3 text-[9px] font-mono text-slate-600 pointer-events-none">
        {graphData.nodes.filter(n => n.type !== 'controller' && n.type !== 'switch').length} devices
      </div>
    </div>
  );
};

export default memo(NetworkTopology);
