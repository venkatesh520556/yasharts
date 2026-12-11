
import type { VercelRequest, VercelResponse } from '@vercel/node';
import { supabase } from '../_lib/supabase.js';

export default async function handler(
  req: VercelRequest,
  res: VercelResponse
) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed.' });
  }

  try {
    const forwardedFor = req.headers['x-forwarded-for'];

const ip = Array.isArray(forwardedFor)
  ? forwardedFor[0]
  : forwardedFor?.split(',')[0]?.trim() || 'unknown';

const { data, error } = await supabase.rpc(
  'increment_visitor_count',
  { p_ip: ip }
);

    if (error) {
      console.error('Visitor increment error:', error);
      return res.status(500).json({
        error: 'Failed to update visitor count.',
      });
    }

    return res.status(200).json({
      count: Number(data),
    });
  } catch (error) {
    console.error('Visitor hit API error:', error);
    return res.status(500).json({
      error: 'Internal server error.',
    });
  }
}
