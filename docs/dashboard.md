# One maintenance slot, three services

The checkout API, an invoice worker and a search index are running the same vulnerable library. Only one can be upgraded today. This example shows how the dashboard distinguishes an exploited advisory, an overdue fix and a risk accepted by a team.

![Exposure Orbit showing three services on day 8](fleet-desktop.png)

[View the mobile layout](fleet-mobile.png) · [Stage 4 run instructions](../stage-4/RUN.md) · [Review the test results](verification.md)

## Start a disposable fleet

From the repository root, use Docker and Bash with curl. Git Bash works on Windows. The commands below start a new container on a random loopback port. Keep the same terminal open for the entire example.

```bash
docker build -t orbit-demo:local stage-4 &&
orbit_id=$(docker run --rm -d --cpus=2 --memory=3g -e PORT=8080 -p 127.0.0.1::8080 orbit-demo:local) &&
orbit_url=http://$(docker port "$orbit_id" 8080/tcp) &&
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 "$orbit_url/health" &&
printf '\nDashboard: %s/dashboard\n' "$orbit_url"
```

## Load the example

**Reset replaces the entire fleet.** Run this block only on the disposable instance above. The four short tokens are local examples. The image includes the original Stage 4 implementation, and all data below goes through its public HTTP interface.

```bash
orbit_post() {
  curl -fsS -H 'Content-Type: application/json' -H "Authorization: Bearer $1" \
    -H "Idempotency-Key: $2" --data "$4" "$orbit_url/$3"
}
(
  set -e
  test -n "$orbit_id"
  test "$orbit_url" = "http://$(docker port "$orbit_id" 8080/tcp)"
  orbit_post ops setup _test/reset '{
    "teams":[{"team_id":"platform","token":"team"}],
    "deployments":[
      {"deployment_id":"checkout-api","team_id":"platform","criticality":5,"windows":[1]},
      {"deployment_id":"invoice-worker","team_id":"platform","criticality":3,"windows":[1]},
      {"deployment_id":"search-index","team_id":"platform","criticality":2,"windows":[1]}],
    "feed_token":"feed","scanner_token":"scan","ops_token":"ops"}'
  orbit_post feed old releases '{"day":0,"package":"parcel","version":"1.0.0"}'
  orbit_post feed new releases '{"day":0,"package":"parcel","version":"1.1.0"}'
  orbit_post feed alert advisories '{"day":0,"advisory_id":"ADV-042","package":"parcel","ranges":[{"introduced":null,"fixed":"1.1.0"}],"severity":92,"likelihood":800}'
  orbit_post feed alert2 advisories '{"day":0,"advisory_id":"ADV-073","package":"parcel","ranges":[{"introduced":null,"fixed":"1.1.0"}],"severity":90,"likelihood":200}'
  for service in checkout-api invoice-worker search-index; do
    orbit_post scan "$service" "deployments/$service/scans" '{"day":0,"packages":[{"package":"parcel","version":"1.0.0"}]}'
  done
  orbit_post feed flag advisories/ADV-042/exploited '{"day":8}'
  orbit_post team accept acceptances '{"deployment_id":"invoice-worker","advisory_id":"ADV-073","day":8,"until":12}'
) && curl -fsS -H 'Authorization: Bearer ops' "$orbit_url/summary"
```

Open the dashboard URL printed earlier. Enter `ops` and choose **Open fleet**. Look for day 8, six open exposures and three marked exploited. The invoice worker's acceptance covers only ADV-073 through day 12. It does not remove that row or cover ADV-042.

## Request a plan, then confirm what actually changed

```bash
orbit_post ops slot plans '{"day":8,"slots":1}'
```

The plan recommends an upgrade. Refresh the dashboard and the six exposures are still there. A plan records intent. A scan confirms which version actually runs.

For this example, report that the checkout API now runs the fixed release.

```bash
orbit_post scan confirm deployments/checkout-api/scans '{"day":8,"packages":[{"package":"parcel","version":"1.1.0"}]}' &&
curl -fsS -H 'Authorization: Bearer ops' "$orbit_url/summary"
```

Choose **Refresh**. The two checkout exposures disappear, leaving four open exposures across the other services. The sample fleet should now match the last column.

| Day 8 | Before the scan | After the scan |
|---|---:|---:|
| Open exposures | 6 | 4 |
| Overdue | 5 | 3 |
| Exploited | 3 | 2 |
| Fleet risk | 49,150 | 23,900 |

To stop the demo and discard only its temporary data, run the following command.

```bash
docker stop "$orbit_id"
```
