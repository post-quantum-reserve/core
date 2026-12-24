import json,sys
d=json.load(open(sys.argv[1])); p=lambda k,v: print("Z",k,json.dumps(v)[:900])
p("sha",d["sha256"]); p("manifest",[(f["rule"],f["severity"]) for f in d["manifest_analysis"]["manifest_findings"]])
c=d["code_analysis"]; p("code",{k:(v["metadata"]["severity"],len(v["files"])) for k,v in c["findings"].items()}); p("code_summary",c.get("summary"))
p("domains",list(d["domains"])); p("urls",d.get("urls")); p("secrets",d.get("secrets")); p("trackers",d["trackers"])
p("android_api",{k:len(v["files"]) for k,v in d.get("android_api",{}).items()})
p("logs",[(l.get("status"),l.get("exception")) for l in d.get("logs",[])]); p("appsec",{k:len(v) if isinstance(v,(list,str)) else v for k,v in d.get("appsec",{}).items()})
