"""Conservative wire projection. NEVER used as the decision acceptance schema.

Deferred constraints are sent as data and enforced by the original local schema.
Property names, required fields, object closure and union branches are preserved.
"""
import copy
import hashlib
import json


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()


def project(schema):
    deferred=[]
    def visit(node,path):
        if not isinstance(node,dict):raise ValueError('Invalid authoritative schema node')
        allowed={'type','properties','required','additionalProperties','items','anyOf','enum','description',
                 'pattern','minLength','maxLength','minimum','maximum','minItems','maxItems'}
        if set(node)-allowed:raise ValueError('Unknown schema keyword; wire projection refused')
        out={}
        for key,value in node.items():
            if key in ('pattern','minLength','maxLength','minimum','maximum','minItems','maxItems') or (
                    key=='enum' and any(isinstance(v,(list,dict)) for v in value)):
                deferred.append(dict(path=path,keyword=key,value=copy.deepcopy(value)))
            elif key=='properties':out[key]={k:visit(v,path+'/properties/'+k) for k,v in value.items()}
            elif key=='items':out[key]=visit(value,path+'/items')
            elif key=='anyOf':out[key]=[visit(v,path+'/anyOf/'+str(i)) for i,v in enumerate(value)]
            else:out[key]=copy.deepcopy(value)
        return out
    wire=visit(schema,'')
    if wire.get('type')!='object' or 'anyOf' in wire:raise ValueError('Function parameters require an object root')
    return wire,dict(version='rea.responses-wire/1',authoritative_sha256=digest(schema),
                     wire_sha256=digest(wire),deferred=deferred,strict=False)
