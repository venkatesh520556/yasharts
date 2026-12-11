
import type { VercelRequest, VercelResponse } from '@vercel/node';
import { supabase } from '../../_lib/supabase.js';

export default async function handler(
  req: VercelRequest,
  res: VercelResponse
) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed.' });
  }

  const rawId = String(req.query.id || '');

  if (!/^\d+$/.test(rawId)) {
    return res.status(400).send('Invalid ID');
  }

  try {
    const id = Number(rawId);

    const { data, error } = await supabase
      .from('artworks')
      .select('image_path')
      .eq('id', id)
      .maybeSingle();

    if (error) throw error;

    if (!data?.image_path) {
      return res.status(404).send('Not found');
    }

    const { data: image } = supabase.storage
      .from('artworks')
      .getPublicUrl(data.image_path);

    res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
    res.setHeader('X-Content-Type-Options', 'nosniff');

    return res.redirect(302, image.publicUrl);
  } catch (error) {
    console.error('Artwork image error:', error);
    return res.status(500).send('Unable to retrieve image');
  }
}
