---
title: "BUUCTF Misc Challenge Writeups"
description: ""
pubDatetime: 2026-02-24 16:28:41
tags: ["BUUCTF", "CTF", "Misc"]
categories: ["Misc"]
---

## How Dare You Kick Me Out?

![How Dare You Kick Me Out?](/images/buuctf-misc-1/%E4%BD%A0%E7%AB%9F%E7%84%B6%E8%B5%B6%E6%88%91%E8%B5%B0.PNG)

```text
flag{stego_is_s0_bor1ing}
```

## Baymax

Something looked off in the file properties. I suspected someone had changed the image height.

![](/images/buuctf-misc-1/dabai1.png)

In 010 Editor, the width and height were `00 00 02 A7` and `00 00 01 00`, respectively. Here’s what I got when I made the height match the width.

![](/images/buuctf-misc-1/dabai2.png)

## The Wuzhen Summit Image

I used the same approach as in “How Dare You Kick Me Out?”

## N Ways to Solve It

The challenge gave me an EXE. I opened it in VS Code and found this long string.

![](/images/buuctf-misc-1/n-way-1.png)

Here’s what I saw when I opened it in a browser.

![](/images/buuctf-misc-1/n-way-2.png)

I scanned the code and adjusted the flag format before submitting it.

```text
flag{dca57f966e4e4e31fd5b15417da63269}
```

## Basic Cracking

I tried the pseudorandom values in turn and then decoded the result from Base64.

```text
flag{70354300a5100ba78068805661b93a5c}
```

## The Secret in the File

I checked the file properties.

![](/images/buuctf-misc-1/file-secret.png)

## Fake ZIP Encryption

I used the same approach to try the pseudorandom values.

```text
flag{Adm1N-B2G-kU-SZIP}
```

## QR

Scanning the QR code brought up a prompt to copy some text.

```text
Welcome to the competition! The password is Flag{878865ce73370a4ce607d21ca01b5e59}
```

## Wireshark

> A hacker used Wireshark to capture traffic while an administrator logged in to a website. The administrator’s password is the answer. Wrap it in `flag{}` before submitting.

The hint pointed me to the POST requests in the capture.

```text
http.request.method==POST
```

![](/images/buuctf-misc-1/wireshark.png)

```text
flag{ffb7567a1d4f4abdffdb54e022f8facd}
```

## Captured Traffic

I started by filtering for POST requests. One contained the word `flag`, so I followed that stream.

![](/images/buuctf-misc-1/%E8%A2%AB%E5%97%85%E6%8E%A2%E7%9A%84%E6%B5%81%E9%87%8F.png)

```text
flag{da73d88936010da1eeeb36e945ec4b97}
```
