# MiniSOC on AWS

MiniSOC runs on one server that you start for a demo. It turns itself off after 3 hours. Visitors get an HTTPS link and need a password.

- [How it works](#how-it-works)
- [What it costs](#what-it-costs)
- [Set it up](#set-it-up)
- [Give a demo](#give-a-demo)
- [Change something](#change-something)
- [Remove everything](#remove-everything)
- [Limits](#limits)

## How it works

```mermaid
flowchart LR
    visitor([Visitor]) -- HTTPS --> cloudfront[CloudFront]
    subgraph aws [AWS, us-east-1]
        cloudfront -- private link --> server[EC2 server with Docker Compose]
        settings[(Parameter Store)] -- passwords and keys --> server
        budget[AWS Budgets]
    end
    you([You]) -- Session Manager --> server
    budget -- email --> you
    github[GitHub] -- newest code at every start --> server
```

| Service | Job | Why this one |
|---|---|---|
| EC2 | The server that runs the containers | Billed only while it runs |
| EBS | Its disk, encrypted | Keeps the data while the server is off |
| CloudFront | The public HTTPS link | Visitors never connect to the server itself |
| Session Manager | A terminal on the server, in the browser | No SSH port or key for anyone to attack or steal |
| Parameter Store | Holds `.env`, encrypted | Passwords stay out of GitHub and the template |
| IAM | Gives the server its own role | It can read its own settings and nothing else in the account |
| Budgets | Emails you about spending | Counts what credits pay for too, which a normal budget hides |
| CloudFormation | Builds all of this from `aws/template.yml` | One step to create it, one to delete it |

The firewall lets in CloudFront only, on one port. Redis and OpenSearch cannot be reached from outside the server.

## What it costs

Prices for US East (N. Virginia), before tax, in December 2026:

| Part | Price | When |
|---|---|---|
| Server (`m7i-flex.large`, 8 GB) | $0.096 an hour | While it runs |
| Its public address | $0.005 an hour | While it runs |
| Disk (30 GB) | $2.40 a month | Always, until you delete the stack |

The rest should cost nothing at this size. With $10 a month you can run it for about 75 hours. Left on all month, it would cost about $76, which is why it turns itself off.

## Set it up

Your AWS user needs permission to create these services. `AdministratorAccess` has it. Choose **US East (N. Virginia)** at the top right of the AWS console and stay there.

**1. Save your settings**

Open [Parameter Store](https://us-east-1.console.aws.amazon.com/systems-manager/parameters/create?region=us-east-1) and create a parameter:

| Field | Value |
|---|---|
| Name | `/minisoc/env` |
| Tier | Standard |
| Type | **SecureString**, with the key it suggests |
| Value | Everything in your `.env` file |

Use new passwords here, not the ones from your computer. Also set `DASHBOARD_VIEWER_PASSWORD`, because `viewer` is the login to share.

**2. Build it**

Open [Create stack](https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/create), choose **Upload a template file** and pick `aws/template.yml`.

| Field | Value |
|---|---|
| Stack name | `minisoc` |
| AlertEmail | Your email address |
| The rest | Leave as it is |

On the last page, tick the box about IAM resources. It is asking about the server's role. Then choose **Submit**.

The stack can take 20 minutes. The server builds the containers in that time, and may need a few minutes more. The link is on the **Outputs** tab, next to `Dashboard`.

## Give a demo

1. **Start:** open the `Server` link from the Outputs tab, then **Instance state > Start instance**.
2. **Wait** a few minutes, then open the `Dashboard` link.
3. **Attack:** open the `Terminal` link and run:
   ```
   cd /opt/minisoc
   sudo docker compose run --rm --build simulator
   ```
4. **Stop:** **Instance state > Stop instance**. If you forget, it turns itself off 3 hours after it started.

For more time, run `sudo shutdown -h +120` in the terminal. That turns it off 2 hours from now instead.

Never choose **Terminate instance**. That deletes the server and its disk. The **Terminate** button in the terminal is different: it only closes the terminal.

## Change something

- **Passwords and keys:** edit `/minisoc/env` in Parameter Store, then stop and start the server. `OPENSEARCH_INITIAL_ADMIN_PASSWORD` is the exception: it is only read the first time.
- **Code:** merge it into `main`. The server gets the newest code each time it starts.
- **The template:** delete the stack and create it again. Updating it can replace the server, which loses its data and can fail halfway, because CloudFront still points to the old one.

If the dashboard does not open, run one of these in the terminal:

| Command | Shows |
|---|---|
| `sudo journalctl -u minisoc` | What happened at the last starts |
| `sudo tail -50 /var/log/cloud-init-output.log` | What happened when the server was first built |
| `cd /opt/minisoc && sudo docker compose ps` | Which containers run |

## Remove everything

Delete the `minisoc` stack in CloudFormation. This deletes the server and its data, the link, the network, the role and the budget. Then delete `/minisoc/env` in Parameter Store, which is not part of the stack.

## Limits

- While the server is off, the link shows a CloudFront error page.
- It is one server. If it fails, nothing takes over.
- CloudFront talks to the server over HTTP, inside AWS's network. Visitors always use HTTPS.
- The firewall lets in all of CloudFront, not only this project's part. Someone who learned the server's address could reach the login page through their own CloudFront, but would still need a password.
- The budget only warns. It does not stop the server, and AWS can take hours to notice new costs.
- The logs come from the simulator. No other computers send logs to it.
