const INVALID_DEVICE_IP_VALUES = new Set([
  '', '0.0.0.0', 'unknown', 'no ip', 'null', 'none', 'n/a', 'nan', 'undefined'
]);
const MISSING_IP_PLACEHOLDERS = new Set(['', 'no ip']);

export const extractDeviceIp = (device = {}) => {
  if (!device || typeof device !== 'object') return null;
  for (const key of ['primary_ip', 'ip']) {
    const val = device[key];
    if (typeof val === 'string') {
      const stripped = val.trim();
      if (stripped && !MISSING_IP_PLACEHOLDERS.has(stripped.toLowerCase())) {
        return stripped;
      }
    }
  }
  for (const listKey of ['ips', 'associated_ips', 'ipAddresses']) {
    const vals = device[listKey];
    if (Array.isArray(vals)) {
      for (const item of vals) {
        if (typeof item === 'string' && item.trim()) {
          return item.trim();
        }
      }
    }
  }
  return null;
};

export const isVisibleDeviceIp = (ip) => {
  if (typeof ip !== 'string') return false;
  const candidate = ip.trim();
  if (!candidate || INVALID_DEVICE_IP_VALUES.has(candidate.toLowerCase())) {
    return false;
  }
  const parts = candidate.split('.');
  if (parts.length !== 4) return false;
  const octets = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) return false;
    octets.push(num);
  }
  return (
    octets[0] === 10 &&
    octets[1] === 10 &&
    octets[2] === 10 &&
    octets[3] >= 1 &&
    octets[3] <= 254
  );
};

export const isVisibleDevice = (device = {}) => (
  Boolean(device && typeof device === 'object' && isVisibleDeviceIp(extractDeviceIp(device)))
);

export const filterVisibleDevices = (records = []) => (
  Array.isArray(records) ? records.filter(isVisibleDevice) : []
);

export const getDeviceDisplayName = (device = {}) => {
  if (device.alias) return device.alias;
  if (device.hostname) return device.hostname;
  
  const mac = device.mac_address || device.mac || device.device_id || '';
  if (mac) {
      const suffix = mac.replace(/[-:]/g, '').slice(-4).toUpperCase();
      const os = (device.os || '').toLowerCase();
      const type = (device.type || device.entity_type || '').toLowerCase();
      if (mac.startsWith('00:00:00:00:00') && type === 'switch') return `OVS-Switch-${suffix}`;
      if (type === 'gateway') return `Gateway`;
      if (os.includes('windows')) return `Engineering-PC-${suffix}`;
      if (os.includes('ubuntu') || os.includes('linux')) return `Client-${suffix}`;
      if (device.vendor && device.vendor !== 'Generic' && device.vendor !== 'Unknown') return `${device.vendor}-${suffix}`;
      return `Client-${suffix}`;
  }

  return 'Unknown Identity';
};

export const getDeviceIcon = (device = {}) => {
  if (device.manual_icon && device.manual_icon.trim()) return device.manual_icon.trim();
  
  const tag = (device.tag || '').toLowerCase();
  const type = (device.entity_type || device.type || device.device_type || '').toLowerCase();
  const vendor = (device.vendor || '').toLowerCase();
  const os = (device.os || '').toLowerCase();
  const name = (device.alias || device.hostname || '').toLowerCase();
  
  if (vendor.includes('apple') || name.includes('macbook') || name.includes('apple') || name.includes('ipad') || name.includes('iphone')) {
    if (tag.includes('mobile') || name.includes('phone') || name.includes('ipad') || name.includes('iphone')) return '📱';
    return '🍎';
  }
  if (vendor.includes('raspberry') || name.includes('raspberry') || name.includes('rpi')) return '🍓';
  
  if (tag.includes('server') || type.includes('server') || os.includes('linux') || os.includes('server') || name.includes('server')) return '🖧';
  if (tag.includes('camera') || name.includes('cam') || vendor.includes('hikvision') || vendor.includes('dahua')) return '📷';
  if (tag.includes('printer') || name.includes('print') || vendor.includes('hp') || vendor.includes('epson') || vendor.includes('canon') || vendor.includes('brother')) return '🖨';
  if (tag.includes('mobile') || os.includes('android') || os.includes('ios') || name.includes('phone')) return '📱';
  if (tag.includes('iot') || name.includes('iot')) return '🤖';
  if (type.includes('gateway') || type.includes('router') || name.includes('gateway') || name.includes('router') || vendor.includes('cisco') || vendor.includes('ubiquiti')) return '🌐';
  if (type.includes('switch') || name.includes('switch')) return '🛰';
  if (type.includes('controller') || name.includes('controller')) return '🧠';
  if (name.includes('desktop') || name.includes('pc') || tag.includes('lab pc') || os.includes('windows')) return '🖥';
  return '💻';
};

export const getDeviceOnlineStatus = (device = {}) => {
  // Authoritative ONOS SecurityState
  const state = (device.currentState || device.activity_state || '').toUpperCase();
  
  if (state === 'OFFLINE') {
    return { status: 'Offline', label: '🔴 Offline', color: 'text-red-400 bg-red-500/10 border-red-500/30' };
  } else if (state === 'UNKNOWN' || state === '') {
    return { status: 'Unknown', label: '⚪ Unknown', color: 'text-slate-400 bg-slate-500/10 border-slate-500/30' };
  } else {
    // Any active enforcement or monitoring state implies dataplane presence
    return { status: 'Live', label: '🟢 Online', color: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30' };
  }
};

export const getTagStyle = (tag = '') => {
  switch (tag.toLowerCase()) {
    case 'critical': return 'bg-red-500/20 text-red-400 border-red-500/40';
    case 'server': return 'bg-orange-500/20 text-orange-400 border-orange-500/40';
    case 'camera': return 'bg-purple-500/20 text-purple-400 border-purple-500/40';
    case 'printer': return 'bg-blue-500/20 text-blue-400 border-blue-500/40';
    case 'mobile': return 'bg-green-500/20 text-green-400 border-green-500/40';
    case 'student': return 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40';
    case 'faculty': return 'bg-cyan-500/20 text-cyan-400 border-cyan-500/40';
    case 'guest': return 'bg-yellow-500/20 text-yellow-400 border-yellow-500/40';
    case 'lab pc': return 'bg-slate-500/20 text-slate-300 border-slate-500/40';
    case 'iot': return 'bg-violet-500/20 text-violet-400 border-violet-500/40';
    default: return 'bg-white/10 text-slate-300 border-white/20';
  }
};
