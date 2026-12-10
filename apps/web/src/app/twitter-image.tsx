import OpenGraphImage from './opengraph-image';

export const alt =
  'Glassgate — The control center for all your AI. Connect your apps once, share memory across assistants and agents, and guard every action with a firewall and approvals.';
export const size = { width: 1200, height: 630 };
export const contentType = 'image/png';

export default async function TwitterImage() {
  return OpenGraphImage();
}
