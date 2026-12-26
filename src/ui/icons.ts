// Line icons for each device type, drawn on a 24x24 grid.
import type { NodeKind } from '../sim/network';

const P = (d: string) => `<path d="${d}"/>`;

export const KIND_ICON: Record<NodeKind, string> = {
  pc: P('M3 4h18v12H3zM9 20h6M12 16v4'),
  laptop: P('M5 5h14v10H5zM2 19h20l-3-4H5z'),
  phone: P('M8 2h8a1 1 0 0 1 1 1v18a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1zM11 19h2'),
  tablet: P('M6 2h12a1 1 0 0 1 1 1v18a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1zM11 19h2'),
  printer: P('M7 8V3h10v5M5 8h14a2 2 0 0 1 2 2v6h-4M7 16H3v-6a2 2 0 0 1 2-2M7 14h10v7H7z'),
  camera: P('M3 7h13v10H3zM16 11l5-3v8l-5-3z'),
  server: P('M4 3h16v7H4zM4 14h16v7H4zM8 6.5h.01M8 17.5h.01M12 6.5h5M12 17.5h5'),
  switch: P('M2 7h20v10H2zM6 11h.01M10 11h.01M14 11h.01M18 11h.01M6 14h.01M10 14h.01M14 14h.01M18 14h.01'),
  ap: P('M5 16h14v5H5zM8.5 18.5h.01M12 16V11M8 9a5.5 5.5 0 0 1 8 0M5 6a10 10 0 0 1 14 0'),
  router: P('M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM12 3v6M9.5 6.5L12 9l2.5-2.5M12 21v-6M9.5 17.5L12 15l2.5 2.5M3 12h6M6.5 9.5L9 12l-2.5 2.5M21 12h-6M17.5 9.5L15 12l2.5 2.5'),
  firewall: P('M3 5h18v14H3zM3 9.7h18M3 14.3h18M9 5v4.7M15 5v4.7M6 9.7v4.6M12 9.7v4.6M18 9.7v4.6M9 14.3V19M15 14.3V19'),
  isp: P('M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM2 12h20M12 2c3 3 4 6.5 4 10s-1 7-4 10c-3-3-4-6.5-4-10s1-7 4-10z'),
  gnb: P('M12 9v13M8 22h8M9.5 16h5M12 9l-3 7M12 9l3 7M12 5.5a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3zM7.5 10a6 6 0 0 1 0-6M16.5 4a6 6 0 0 1 0 6M4.5 12a10 10 0 0 1 0-10M19.5 2a10 10 0 0 1 0 10'),
  upf: P('M4 5h16v14H4zM8 9h8M13 6l3 3-3 3M16 15H8M11 12l-3 3 3 3'),
  lb: P('M12 3a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM12 9v3M5 12h14M5 12v3M12 12v3M19 12v3M5 15a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM12 15a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM19 15a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z'),
  vpn: P('M12 2l8 3v6c0 5-3.4 9-8 11-4.600-2-8-6-8-11V5zM9 11V9a3 3 0 0 1 6 0v2M8.500 11h7v5h-7z'),
};

export const iconSvg = (kind: NodeKind, size = 20): string =>
  `<svg class="ico" viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${KIND_ICON[kind]}</svg>`;

export const LOCK = `<svg class="ico" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 11h12v10H6zM8.5 11V7a3.5 3.5 0 0 1 7 0v4"/></svg>`;
export const UNLOCK = `<svg class="ico" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 11h12v10H6zM8.5 11V7a3.5 3.5 0 0 1 6.8-1.2"/></svg>`;
