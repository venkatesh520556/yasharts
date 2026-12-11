
import type { VercelRequest, VercelResponse } from '@vercel/node';
import { supabase } from '../_lib/supabase.js';
import { createAdminToken, hashPassword } from '../_lib/auth.js';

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

  if (password.length < 6 || password.length > 128) {
    return res.status(400).json({
      error: 'Password must be between 6 and 128 characters.',
    });
  }

  try {
    const { data: existing, error: readError } = await supabase
      .from('admin_settings')
      .select('key')
      .eq('key', 'password_hash')
      .maybeSingle();

    if (readError) throw readError;

    if (existing || (process.env.ADMIN_PASSWORD || '').trim()) {
      return res.status(403).json({
        error: 'Admin password is already configured.',
      });
    }

    const passwordHash = await hashPassword(password);

    const { error: insertError } = await supabase
      .from('admin_settings')
      .insert({
        key: 'password_hash',
        value: passwordHash,
      });

    if (insertError) {
      if (insertError.code === '23505') {
        return res.status(403).json({
          error: 'Admin password is already configured.',
        });
      }
      throw insertError;
    }

    return res.status(200).json({
      token: createAdminToken(),
    });
  } catch (error) {
    console.error('Admin setup error:', error);
    return res.status(500).json({ error: 'Unable to configure admin.' });
  }
}
