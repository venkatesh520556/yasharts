
import type { VercelRequest, VercelResponse } from '@vercel/node';
import { supabase } from './_lib/supabase.js';

export default async function handler(
  req: VercelRequest,
  res: VercelResponse
) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed.' });
  }

  try {
    const { data, error } = await supabase
      .from('site_metrics')
      .select('count')
      .eq('key', 'visitors')
      .maybeSingle();

    if (error) {
      console.error('Visitor count error:', error);
      return res.status(500).json({ error: 'Failed to fetch visitor count.' });
    }

    return res.status(200).json({
      count: data ? Number(data.count) : 0,
    });
  } catch (error) {
    console.error('Visitor API error:', error);
    return res.status(500).json({ error: 'Internal server error.' });
  }
}
