
import type { VercelRequest, VercelResponse } from '@vercel/node';
import { supabase } from '../_lib/supabase.js';
import {
  createAdminToken,
  verifyPassword,
  verifyConstantTimeString,
} from '../_lib/auth.js';

export default async function handler(
  req: VercelRequest,
  res: VercelResponse
) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed.' });
  }

  const password =
    typeof req.body?.password === 'string'
      ? req.body.password.trim()
      : '';

  if (!password || password.length > 256) {
    return res.status(400).json({ error: 'Enter the admin password.' });
  }

  try {
    const envPassword = (process.env.ADMIN_PASSWORD || '').trim();

    const { data, error } = await supabase
      .from('admin_settings')
      .select('value')
      .eq('key', 'password_hash')
      .maybeSingle();

    if (error) throw error;

    let valid = false;

    if (envPassword) {
      valid = verifyConstantTimeString(password, envPassword);
    } else if (data?.value) {
      valid = await verifyPassword(password, data.value);
    } else {
      return res.status(400).json({
        error: 'Admin password is not configured yet.',
      });
    }

    if (!valid) {
      return res.status(401).json({ error: 'Wrong password.' });
    }

    return res.status(200).json({
      token: createAdminToken(),
    });
  } catch (error) {
    console.error('Admin login error:', error);
    return res.status(500).json({ error: 'Unable to process admin login.' });
  }
}
