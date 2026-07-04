import { createClient } from "@supabase/supabase-js";

const SUPABASE_SERVICE_ROLE_KEY = "sbp_1234567890abcdefghijklmnop";
const SUPABASE_ANON_KEY = "sbp_anon_1234567890abcdefghijklmnop";

export const supabase = createClient("https://example.supabase.co", SUPABASE_SERVICE_ROLE_KEY);
