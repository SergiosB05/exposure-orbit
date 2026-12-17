// Run against a disposable test server with Playwright available.
const {webkit} = require(process.env.PWCORE || 'playwright')
const assert = require('node:assert/strict')
async function check(browser, width) {
  const page = await browser.newPage({viewport:{width,height:844}})
  const origin = process.argv[2]
  const external = []
  page.on('request', req => { if (!req.url().startsWith(origin + '/')) external.push(req.url()) })
  page.setDefaultTimeout(3000)
  await page.goto(origin + '/dashboard')
  const id = name => page.getByTestId(name)
  assert.equal(await id('summary-day').isVisible(), false)
  const open = async token => {
    await id('dashboard-token').fill(token)
    await id('dashboard-open').click()
  }
  await open('bad')
  await id('dashboard-error').waitFor()
  await open('o')
  await id('summary-day').waitFor()
  const api = async path => (await fetch(origin + path, {headers:{Authorization:'Bearer o'}})).json()
  const summary = await api('/summary')
  for (const [k,v] of Object.entries(summary))
    assert.equal(await id('summary-'+k.replaceAll('_','-')).textContent(), String(v))
  for (const eco of ['crane','heron','plain','wren','']) {
    await id('exposures-ecosystem').selectOption(eco)
    await id('summary-day').waitFor()
    await id('dashboard-refresh').click()
    await id('summary-day').waitFor()
    assert.equal(await id('exposures-ecosystem').inputValue(), eco)
    const expected = await api('/exposures?limit=50'+(eco ? '&ecosystem='+eco : ''))
    const actual = await id('exposures').evaluate(node => Array.from(node.children, row =>
      [row.dataset.testid,...Array.from(row.querySelectorAll('[data-testid]'), x=>[x.dataset.testid,x.textContent])]))
    assert.deepEqual(actual, expected.exposures.map(x => {
      const prefix = 'exposure-'+x.deployment_id+'/'+x.advisory_id
      return [prefix,[prefix+'-package',ecoOrName(x)],[prefix+'-version',x.version],
        [prefix+'-due',String(x.fix_by)],[prefix+'-state',x.exploited?'exploited':x.overdue?'overdue':'open']]
    }))
  }
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth))
  assert.ok(await id('exposure-d/crane1').textContent().then(x=>x.includes('Risk accepted')))
  await open('t')
  await id('dashboard-error').waitFor()
  assert.equal(await id('summary-day').isVisible(), false)
  assert.equal(await id('exposures').isVisible(), false)
  assert.deepEqual(external, [])
  console.log('WebKit dashboard passed')
}
function ecoOrName(x) { return x.ecosystem+' '+x.package }
webkit.launch().then(async b => {try {await check(b,1280);await check(b,390)} finally {await b.close()}})
