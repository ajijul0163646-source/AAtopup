# AAtopup Super Admin

## এতে যা আছে
- Admin login (bcrypt password hash, session, login rate limit)
- Dashboard sales/order counts
- Diamond package add/disable
- Order list and status updates
- Customer create/block/unblock
- Payment number and site settings
- Activity logs

## Render-এ চালানো
1. Render-এ একটি PostgreSQL database তৈরি করুন এবং Internal Database URL কপি করুন।
2. এই ফোল্ডার GitHub repository-তে আপলোড করুন।
3. Render Web Service তৈরি/আপডেট করুন: Build Command `npm install`, Start Command `npm start`।
4. Environment Variables-এ `.env.example`-এর মানগুলো দিন। `DATABASE_URL`-এ Render-এর database URL দিন।
5. `SESSION_SECRET`-এ কমপক্ষে 32 অক্ষরের random secret দিন। `ADMIN_EMAIL` ও `ADMIN_PASSWORD` নিজের শক্তিশালী তথ্য দিয়ে দিন।
6. Deploy হওয়ার পর `/` খুলে Admin Login করুন।

## গুরুত্বপূর্ণ সীমাবদ্ধতা
এটি একটি আলাদা starter admin backend। আপনার বর্তমান AAtopup customer website, তার database schema, existing login/order/payment routes-এর সঙ্গে স্বয়ংক্রিয়ভাবে যুক্ত নয়। সংযুক্ত করতে বর্তমান `server.js` এবং database schema অনুযায়ী route ও table mapping করতে হবে।
Automatic Free Fire top-up এখানে ইচ্ছাকৃতভাবে placeholder: প্রতিটি provider-এর API URL, authentication, request body, signature এবং response format আলাদা। provider-এর official API documentation না পাওয়া পর্যন্ত কোনো বাস্তব top-up request পাঠানো হবে না।
Payment gateway verification-ও স্বয়ংক্রিয় নয়; আপাতত admin order status হাতে আপডেট করে।
Production-এ deploy করার আগে backup, HTTPS, access policy, CSRF review এবং provider integration পরীক্ষা করুন।
