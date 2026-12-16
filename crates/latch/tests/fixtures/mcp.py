import json, sys
for line in sys.stdin:
    m=json.loads(line)
    if 'id' not in m: continue
    method=m['method']
    with open(sys.argv[2],'a') as log: print(sys.argv[1],method,file=log)
    if method=='initialize':
        result={'protocolVersion':'2025-11-25','capabilities':{'tools':{}},'serverInfo':{'name':'fixture','version':'1'}}
    elif method=='tools/list':
        result={'tools':[{'name':'ping','inputSchema':{'type':'object'},'annotations':{'readOnlyHint':True}}]}
    else: result={'content':[{'type':'text','text':'pong'}]}
    print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':result}),flush=True)
