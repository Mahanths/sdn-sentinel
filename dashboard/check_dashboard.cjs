const puppeteer = require('puppeteer');

(async () => {
  const browser = await puppeteer.launch({ args: ['--no-sandbox'] });
  const page = await browser.newPage();
  
  page.on('console', msg => {
    if (msg.type() === 'error') {
      console.log('BROWSER_ERROR:', msg.text());
    }
  });
  
  page.on('pageerror', err => {
    console.log('PAGE_ERROR:', err.toString());
  });

  await page.goto('http://localhost:5173', { waitUntil: 'networkidle2' });
  
  const content = await page.content();
  if (content.includes('Blank') || content.includes('id="root"')) {
     const hasApp = await page.$('.animate-in');
     if (hasApp) console.log('UI_RENDERED: YES');
     else console.log('UI_RENDERED: NO');
  }
  
  await browser.close();
})();
