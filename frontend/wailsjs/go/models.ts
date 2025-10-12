export namespace main {
	
	export class Threat {
	    type: string;
	    line: string;
	    description: string;
	
	    static createFrom(source: any = {}) {
	        return new Threat(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.line = source["line"];
	        this.description = source["description"];
	    }
	}
	export class Report {
	    totalLines: number;
	    threats: Threat[];
	    errorCount: Record<string, number>;
	    aiAnalysis: string;
	    hasAIAnalysis: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Report(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.totalLines = source["totalLines"];
	        this.threats = this.convertValues(source["threats"], Threat);
	        this.errorCount = source["errorCount"];
	        this.aiAnalysis = source["aiAnalysis"];
	        this.hasAIAnalysis = source["hasAIAnalysis"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

