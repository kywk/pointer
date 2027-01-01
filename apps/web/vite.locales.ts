// One file for each language, so that a page fetches only the one it shows.
export const localeChunk = {
  debugName: 'locale',
  name: (id: string) => `locale-${/[\\/]locales[\\/]([^\\/]+)[\\/]/.exec(id)![1]}`,
  test: /[\\/]locales[\\/][^\\/]+[\\/][^\\/]+\.json$/,
}
