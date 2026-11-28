export async function fetchAllPages(fetchPage, { maxPages = 50, concurrency = 4 } = {}) {
  const first = await fetchPage(1);
  const items = [...(first?.items || [])];
  const totalPages = Math.min(first?.total_pages || 1, maxPages);

  if (totalPages <= 1) {
    return items;
  }

  const batchSize = Math.max(1, concurrency);
  for (let start = 2; start <= totalPages; start += batchSize) {
    const end = Math.min(start + batchSize - 1, totalPages);
    const batch = [];
    for (let page = start; page <= end; page += 1) {
      batch.push(fetchPage(page));
    }
    const results = await Promise.all(batch);
    for (const res of results) {
      if (Array.isArray(res?.items)) {
        items.push(...res.items);
      }
    }
  }

  return items;
}
