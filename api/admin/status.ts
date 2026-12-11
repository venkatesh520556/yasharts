
import type { VercelRequest, VercelResponse } from '@vercel/node';
import { supabase } from '../_lib/supabase.js';
import { verifyAdminToken } from '../_lib/auth.js';

export default async function handler(
  req: VercelRequest,
  res: VercelResponse
) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed.' });
  }

  try {
    const { data, error } = await supabase
      .from('admin_settings')
      .select('value')
      .eq('key', 'password_hash')
      .maybeSingle();

    if (error) throw error;

    const configured = Boolean(
      (process.env.ADMIN_PASSWORD || '').trim() || data?.value
    );

    const authenticated = verifyAdminToken(
      req.headers.authorization
    );

    return res.status(200).json({
      configured,
      authenticated,
    });
  } catch (error) {
    console.error('Admin status error:', error);
    return res.status(500).json({ error: 'Unable to check admin status.' });
  }
}
