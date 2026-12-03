// Andaru's source, offered to everyone who uses it over the network, as the AGPL asks.
export const sourceRepository = 'https://github.com/andaru-project/andaru';

// Where the running version's source is, as the AGPL asks: a release's tag, a nightly's commit (v<date>.<N>.<commit>),
// and the repository for a build that names neither.
export function sourceUrl(version: string): string {
  if (/^\d+\.\d+\.\d+(-(a|b|rc)\.\d+)?$/.test(version)) return `${sourceRepository}/tree/v${version}`;
  const nightly = /^v\d{4}-\d{2}-\d{2}\.\d+\.([0-9a-f]{7,40})$/.exec(version);
  return nightly ? `${sourceRepository}/tree/${nightly[1]}` : sourceRepository;
}
